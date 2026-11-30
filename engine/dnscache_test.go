package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDNSCacheCachesPositiveAnswers(t *testing.T) {
	var calls atomic.Int64
	base := func(context.Context, string) ([]net.IPAddr, error) {
		calls.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	c := newDNSCache(base)
	for i := 0; i < 5; i++ {
		addrs, err := c.Resolve(context.Background(), "Example.COM")
		if err != nil || len(addrs) != 1 {
			t.Fatalf("resolve %d: %v %v", i, addrs, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one upstream lookup, got %d", calls.Load())
	}
}

func TestDNSCacheSingleflight(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int64
	base := func(context.Context, string) ([]net.IPAddr, error) {
		calls.Add(1)
		<-release
		return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
	}
	c := newDNSCache(base)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := c.Resolve(context.Background(), "slow.example")
			if err != nil || len(addrs) != 1 {
				t.Errorf("concurrent resolve failed: %v %v", addrs, err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("20 concurrent lookups must collapse to 1, got %d", calls.Load())
	}
}

func TestDNSCacheNegativeTTL(t *testing.T) {
	var calls atomic.Int64
	boom := errors.New("resolver down")
	base := func(context.Context, string) ([]net.IPAddr, error) {
		calls.Add(1)
		return nil, boom
	}
	c := newDNSCache(base)
	if _, err := c.Resolve(context.Background(), "bad.example"); err == nil {
		t.Fatal("expected error")
	}
	if _, err := c.Resolve(context.Background(), "bad.example"); !errors.Is(err, errDNSSuppressed) {
		t.Fatalf("second lookup must hit the negative cache, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("negative answer must not re-query, got %d calls", calls.Load())
	}
	// Literal IPs bypass the cache.
	addrs, err := c.Resolve(context.Background(), "10.1.2.3")
	if err != nil || len(addrs) != 1 || addrs[0].IP.String() != "10.1.2.3" {
		t.Fatalf("literal address resolve: %v %v", addrs, err)
	}
}

func TestDNSCachePurgeAndEviction(t *testing.T) {
	base := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	c := newDNSCache(base)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var fakeNow atomic.Value
	fakeNow.Store(now)
	c.now = func() time.Time { return fakeNow.Load().(time.Time) }
	for i := 0; i < 10; i++ {
		_, _ = c.Resolve(context.Background(), hostForKey(i))
	}
	if c.Size() != 10 {
		t.Fatalf("size=%d, want 10", c.Size())
	}
	fakeNow.Store(now.Add(5 * time.Minute))
	if removed := c.PurgeExpired(); removed != 10 {
		t.Fatalf("purged %d, want 10", removed)
	}
	if c.Size() != 0 {
		t.Fatalf("cache must be empty after purge, size=%d", c.Size())
	}
	// Eviction bound
	fakeNow.Store(now)
	for i := 0; i < dnsCacheMaxEntries+50; i++ {
		c.storeLocked(hostForKey(i), dnsCacheEntry{expiresAt: now.Add(time.Hour)}, now)
	}
	if c.Size() > dnsCacheMaxEntries {
		t.Fatalf("cache exceeded bound: %d", c.Size())
	}
}

func hostForKey(i int) string {
	return "host-" + strconv.Itoa(i) + ".example"
}
