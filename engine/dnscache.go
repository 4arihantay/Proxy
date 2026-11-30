package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// DNS cache parameters. With 250+ users the same handful of destinations is
// resolved thousands of times per minute; every client-facing request used to
// hit net.DefaultResolver again, so a slow or blipping resolver stalled the
// whole proxy. A short-TTL cache with singleflight collapses duplicate lookups
// and keeps steady-state traffic off the resolver entirely.
const (
	dnsCacheMaxEntries     = 8192
	dnsCachePositiveTTL    = 60 * time.Second
	dnsCacheNegativeTTL    = 10 * time.Second
	dnsCacheMaxStaleWindow = 10 * time.Second
)

// maxDNSLookupWait bounds how long a request will sit behind a slow shared
// lookup before it is failed. The in-flight leader keeps running so late
// followers still get its answer for the negative-TTL window.
const maxDNSLookupWait = 10 * time.Second

var errDNSSuppressed = errors.New("cached DNS negative answer")

type dnsCacheEntry struct {
	addrs     []net.IPAddr
	err       error
	expiresAt time.Time
}

type dnsLookupGroup struct {
	ready chan struct{}
	addrs []net.IPAddr
	err   error
}

// dnsCache wraps a host lookup function with a bounded positive/negative TTL
// cache and per-host singleflight. It is safe for concurrent use.
type dnsCache struct {
	mu       sync.Mutex
	lookup   func(context.Context, string) ([]net.IPAddr, error)
	entries  map[string]dnsCacheEntry
	inflight map[string]*dnsLookupGroup
	// order tracks insertion order so eviction is deterministic and cheap
	order []string
	now   func() time.Time
}

func newDNSCache(base func(context.Context, string) ([]net.IPAddr, error)) *dnsCache {
	if base == nil {
		base = net.DefaultResolver.LookupIPAddr
	}
	return &dnsCache{
		lookup:   base,
		entries:  make(map[string]dnsCacheEntry),
		inflight: make(map[string]*dnsLookupGroup),
		now:      time.Now,
	}
}

// Resolve returns cached answers when fresh, coalesces concurrent lookups for
// the same host into one upstream query, and caches failures briefly so a dead
// resolver cannot make every client request wait on its own timeout.
func (c *dnsCache) Resolve(ctx context.Context, host string) ([]net.IPAddr, error) {
	key := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if key == "" {
		return nil, errors.New("empty DNS host")
	}
	// Literal addresses never need DNS; keep them off the cache entirely.
	if ip := net.ParseIP(key); ip != nil {
		return []net.IPAddr{{IP: ip}}, nil
	}

	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && c.now().Before(entry.expiresAt) {
		c.mu.Unlock()
		if entry.err != nil {
			return nil, errDNSSuppressed
		}
		return append([]net.IPAddr(nil), entry.addrs...), nil
	}
	if group, ok := c.inflight[key]; ok {
		ready := group.ready
		c.mu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(maxDNSLookupWait):
			return nil, context.DeadlineExceeded
		}
		if group.err != nil {
			return nil, group.err
		}
		return append([]net.IPAddr(nil), group.addrs...), nil
	}
	group := &dnsLookupGroup{ready: make(chan struct{})}
	c.inflight[key] = group
	c.mu.Unlock()

	addrs, err := c.lookup(ctx, key)

	c.mu.Lock()
	now := c.now()
	if err != nil {
		group.err = err
		c.storeLocked(key, dnsCacheEntry{err: err, expiresAt: now.Add(dnsCacheNegativeTTL)}, now)
	} else if len(addrs) == 0 {
		group.err = &net.DNSError{Err: "no such host", Name: key, IsNotFound: true}
		c.storeLocked(key, dnsCacheEntry{err: group.err, expiresAt: now.Add(dnsCacheNegativeTTL)}, now)
	} else {
		copied := append([]net.IPAddr(nil), addrs...)
		group.addrs = copied
		c.storeLocked(key, dnsCacheEntry{addrs: copied, expiresAt: now.Add(dnsCachePositiveTTL)}, now)
	}
	delete(c.inflight, key)
	c.mu.Unlock()
	close(group.ready)

	if group.err != nil {
		return nil, group.err
	}
	return append([]net.IPAddr(nil), group.addrs...), nil
}

// storeLocked inserts or refreshes one entry and enforces the size bound with
// FIFO eviction of the oldest inserted keys.
func (c *dnsCache) storeLocked(key string, entry dnsCacheEntry, now time.Time) {
	if _, exists := c.entries[key]; !exists {
		c.order = append(c.order, key)
	} else {
		// Refresh: move to the back of the eviction order.
		for i, k := range c.order {
			if k == key {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
		c.order = append(c.order, key)
	}
	c.entries[key] = entry
	for len(c.entries) > dnsCacheMaxEntries && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
}

// PurgeExpired removes stale entries; the periodic maintenance loop calls it
// so a long-lived engine does not hold onto a full eviction list of dead hosts.
func (c *dnsCache) PurgeExpired() int {
	now := c.now().Add(dnsCacheMaxStaleWindow)
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, k)
			removed++
		}
	}
	if removed > 0 {
		kept := make([]string, 0, len(c.order))
		for _, k := range c.order {
			if _, ok := c.entries[k]; ok {
				kept = append(kept, k)
			}
		}
		c.order = kept
	}
	return removed
}

func (c *dnsCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
