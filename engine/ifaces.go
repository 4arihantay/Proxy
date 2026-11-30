package main

import (
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// errEgressInterfaceMissing means the operator pinned traffic to a named
// adapter that is not present right now (VPN disconnected, NIC disabled). The
// dial fails closed with an actionable reason instead of silently escaping
// through another adapter.
var errEgressInterfaceMissing = errors.New("bound egress interface is not present")

// ifaceResolver maps stable adapter names (which survive reconnects and index
// renumbering) onto the current OS interface index. Interface indices change
// whenever adapters are re-enumerated, so bindings keyed on index alone break
// silently; names are the durable identity and the index is only a per-dial
// lookup. Results are cached briefly because net.Interfaces() is a syscall on
// the hot path.
type ifaceResolver struct {
	mu      sync.Mutex
	byName  map[string]int
	fetched time.Time
	ttl     time.Duration
	now     func() time.Time
	entries func() ([]net.Interface, error)
}

func newIfaceResolver() *ifaceResolver {
	return &ifaceResolver{
		byName:  make(map[string]int),
		ttl:     15 * time.Second,
		now:     time.Now,
		entries: net.Interfaces,
	}
}

// globalIface is used at dial time; it is created once at process start.
var globalIface = newIfaceResolver()

func (r *ifaceResolver) refreshLocked() {
	if !r.fetched.IsZero() && r.now().Sub(r.fetched) < r.ttl {
		return
	}
	list, err := r.entries()
	if err != nil {
		// Keep the previous snapshot; a transient enumeration failure must not
		// take down working egress bindings.
		r.fetched = r.now().Add(-r.ttl + 2*time.Second)
		return
	}
	r.byName = make(map[string]int, len(list))
	for _, iface := range list {
		r.byName[strings.ToLower(iface.Name)] = iface.Index
	}
	r.fetched = r.now()
}

// Index returns the live interface index for a name.
func (r *ifaceResolver) Index(name string) (int, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refreshLocked()
	idx, ok := r.byName[name]
	return idx, ok
}

// resolveIndex returns the interface index to bind a socket to. A named
// binding is re-resolved on every call so adapter renumbering (VPN reconnects)
// heals without a config rewrite; the stored index is only a fallback for
// configs that predate named bindings.
func (r *ifaceResolver) resolveIndex(name string, fallback int) (int, error) {
	if name == "" {
		return fallback, nil
	}
	if idx, ok := r.Index(name); ok {
		return idx, nil
	}
	return 0, errEgressInterfaceMissing
}
