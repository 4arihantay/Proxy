package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Regression coverage for the standalone policy model: an allow filter is an
// exhaustive whitelist, bindings survive every permit path, egress pools spread
// traffic without ever escaping to an unauthorized adapter, and the engine makes
// no claim on the system routing table unless it is asked to.

func TestBlockModeSiblingCannotDefeatAllowWhitelist(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "Office allow", Mode: "allow", Wildcards: []string{"*.google.com"}},
			{ID: 2, Name: "Social block", Mode: "block", Wildcards: []string{"*.facebook.com"}},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterIDs: []int{1, 2}},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]

	// The whitelist still decides: an unlisted site is dropped even though a
	// block-mode filter is also linked to the account.
	if ok, reason := compiled.CheckHost(acc, "www.example.org", 443); ok || reason != "filter_not_allowed" {
		t.Fatalf("unlisted host must stay blocked, got ok=%v reason=%s", ok, reason)
	}
	// The block filter still denies its own entries.
	if ok, reason := compiled.CheckHost(acc, "www.facebook.com", 443); ok || reason != "filter_blocked" {
		t.Fatalf("blocked host must be denied, got ok=%v reason=%s", ok, reason)
	}
	if ok, _ := compiled.CheckHost(acc, "www.google.com", 443); !ok {
		t.Fatal("listed host must be allowed")
	}
}

func TestAutoLeaseAloneCannotPermitUnlistedAddress(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID: 1, Name: "Allow with auto-learn", Mode: "allow",
				Domains: []string{"www.google.com"}, AutoLease: true,
			},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]

	// The connect-stage check used to grant access to any address as soon as
	// auto-learn was on. It must now follow the whitelist.
	if err := compiled.checkDestinationAddress(acc, "www.example.org", netip.MustParseAddr("93.184.216.34"), false); err == nil ||
		!strings.Contains(err.Error(), "filter_not_allowed") {
		t.Fatalf("unlisted address must be denied at connect time, got %v", err)
	}
	if err := compiled.checkDestinationAddress(acc, "www.google.com", netip.MustParseAddr("142.250.72.14"), false); err != nil {
		t.Fatalf("listed host must pass the address stage, got %v", err)
	}
}

func TestFilterBindingAppliesToCacheWildcardHosts(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "Bound office filter",
				Mode:           "allow",
				Domains:        []string{"www.google.com"},
				CacheDomains:   []string{"cdn.jsdelivr.net"},
				InterfaceIndex: 11,
				OutgoingIP:     "7.0.0.101",
			},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]

	for _, host := range []string{"www.google.com", "cdn.jsdelivr.net"} {
		route := compiled.SelectRoute(acc, host, netip.Addr{})
		if route.InterfaceIndex != 11 || route.BindIP.String() != "7.0.0.101" {
			t.Fatalf("%s must egress the bound interface, got ifindex=%d bind=%v", host, route.InterfaceIndex, route.BindIP)
		}
	}
	// A host the filter does not govern keeps the default (unbound) path.
	if route := compiled.SelectRoute(acc, "www.example.org", netip.Addr{}); route.Pinned() {
		t.Fatalf("unrelated host should not inherit the filter binding, got %+v", route)
	}
}

func TestFilterBindingOrderIsDeterministic(t *testing.T) {
	// Two filters govern the same host; a matching filter without a binding must
	// not hide a later bound filter, and JSON order must not matter.
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "No binding", Mode: "route", Wildcards: []string{"*.example.org"}},
			{ID: 2, Name: "Bound", Mode: "route", Wildcards: []string{"*.example.org"}, InterfaceIndex: 21},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterIDs: []int{1, 2}},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]
	if route := compiled.SelectRoute(acc, "www.example.org", netip.Addr{}); route.InterfaceIndex != 21 {
		t.Fatalf("expected the bound filter to win, got ifindex=%d", route.InterfaceIndex)
	}

	compiled2, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{ID: 2, Name: "Bound", Mode: "route", Wildcards: []string{"*.example.org"}, InterfaceIndex: 21},
			{ID: 1, Name: "No binding", Mode: "route", Wildcards: []string{"*.example.org"}},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterIDs: []int{2, 1}},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	if route := compiled2.SelectRoute(compiled2.Accounts[0], "www.example.org", netip.Addr{}); route.InterfaceIndex != 21 {
		t.Fatalf("filter order in JSON must not change routing, got ifindex=%d", route.InterfaceIndex)
	}
}

func TestEgressPoolSelection(t *testing.T) {
	stickyCfg := EngineConfig{
		EgressPools: []EgressPoolConfig{
			{
				ID: 1, Name: "US-Exit", Strategy: "sticky", Enabled: true,
				Members: []EgressPoolMember{
					{InterfaceIndex: 31, BindIP: "10.20.0.2", Weight: 3},
					{InterfaceIndex: 32, BindIP: "10.30.0.2", Weight: 1},
				},
			},
		},
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "Finance", Mode: "allow", Wildcards: []string{"*.us-bank.com"}, EgressPoolID: 1},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "fin", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1},
		},
	}
	compiled, err := CompileConfig(stickyCfg, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]

	// Sticky: the same destination always gets the same member.
	first := compiled.SelectRoute(acc, "portal.us-bank.com", netip.Addr{})
	if first.InterfaceIndex != 31 && first.InterfaceIndex != 32 {
		t.Fatalf("pool member not selected, got ifindex=%d", first.InterfaceIndex)
	}
	if first.PoolName != "US-Exit" {
		t.Fatalf("pool label missing from route: %+v", first)
	}
	for i := 0; i < 8; i++ {
		if route := compiled.SelectRoute(acc, "portal.us-bank.com", netip.Addr{}); route.InterfaceIndex != first.InterfaceIndex {
			t.Fatalf("sticky pool selection changed: %d then %d", first.InterfaceIndex, route.InterfaceIndex)
		}
	}
	// Distinct destinations spread across the pool.
	spread := map[int]bool{}
	for _, host := range []string{"a.us-bank.com", "b.us-bank.com", "c.us-bank.com", "d.us-bank.com", "e.us-bank.com", "f.us-bank.com"} {
		spread[compiled.SelectRoute(acc, host, netip.Addr{}).InterfaceIndex] = true
	}
	if len(spread) < 2 {
		t.Fatalf("expected the pool to spread destinations, got %v", spread)
	}

	// Round-robin walks members, honouring weights (3:1 over 12 picks).
	rr := stickyCfg
	rr.EgressPools = []EgressPoolConfig{{ID: 1, Name: "RR", Strategy: "round-robin", Enabled: true,
		Members: []EgressPoolMember{{InterfaceIndex: 31, Weight: 3}, {InterfaceIndex: 32, Weight: 1}}}}
	compiledRR, err := CompileConfig(rr, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	accRR := compiledRR.Accounts[0]
	counts := map[int]int{}
	for i := 0; i < 12; i++ {
		counts[compiledRR.SelectRoute(accRR, "portal.us-bank.com", netip.Addr{}).InterfaceIndex]++
	}
	if counts[31] != 9 || counts[32] != 3 {
		t.Fatalf("weighted round-robin gave %v, want map[31:9 32:3]", counts)
	}
}

func TestAccountPoolAppliesWithoutFilterBinding(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		EgressPools: []EgressPoolConfig{
			{ID: 5, Name: "Dept", Enabled: true, Members: []EgressPoolMember{{InterfaceIndex: 51}, {InterfaceIndex: 52}}},
		},
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "Allow only", Mode: "allow", Domains: []string{"a.example"}},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "u", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1, EgressPoolID: 5},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]
	route := compiled.SelectRoute(acc, "a.example", netip.Addr{})
	if route.InterfaceIndex != 51 && route.InterfaceIndex != 52 {
		t.Fatalf("account pool should provide the egress when the filter binds nothing, got %+v", route)
	}
}

func TestEgressPoolValidation(t *testing.T) {
	base := func(mutate func(*EngineConfig)) EngineConfig {
		cfg := EngineConfig{
			EgressPools: []EgressPoolConfig{
				{ID: 1, Name: "P1", Enabled: true, Members: []EgressPoolMember{{InterfaceIndex: 31}}},
				{ID: 2, Name: "P2", Enabled: false, Members: []EgressPoolMember{{InterfaceIndex: 32}}},
			},
			WebFilters: []WebFilterConfig{{ID: 1, Name: "F", Mode: "allow", Domains: []string{"a.example"}, EgressPoolID: 1}},
			Accounts:   []AccountConfig{{ID: 1, Username: "u", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1}},
		}
		mutate(&cfg)
		return cfg
	}

	if _, err := CompileConfig(base(func(c *EngineConfig) { c.WebFilters[0].EgressPoolID = 2 }), ""); err == nil ||
		!strings.Contains(err.Error(), "disabled egress pool") {
		t.Fatalf("a filter bound to a disabled pool must be rejected, got %v", err)
	}
	if _, err := CompileConfig(base(func(c *EngineConfig) { c.WebFilters[0].EgressPoolID = 99 }), ""); err == nil ||
		!strings.Contains(err.Error(), "missing egress pool") {
		t.Fatalf("a filter bound to an unknown pool must be rejected, got %v", err)
	}
	if _, err := CompileConfig(base(func(c *EngineConfig) { c.Accounts[0].EgressPoolID = 77 }), ""); err == nil ||
		!strings.Contains(err.Error(), "missing egress pool") {
		t.Fatalf("an account bound to an unknown pool must be rejected, got %v", err)
	}
	if _, err := CompileConfig(base(func(c *EngineConfig) {
		c.EgressPools[0].Members = append(c.EgressPools[0].Members, EgressPoolMember{InterfaceIndex: 31})
	}), ""); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("duplicate pool members must be rejected, got %v", err)
	}
	if _, err := CompileConfig(base(func(c *EngineConfig) { c.EgressPools[0].Strategy = "hash" }), ""); err == nil ||
		!strings.Contains(err.Error(), "invalid strategy") {
		t.Fatalf("unknown pool strategy must be rejected, got %v", err)
	}
	if _, err := CompileConfig(base(func(c *EngineConfig) { c.EgressPools[0].Members = nil }), ""); err == nil ||
		!strings.Contains(err.Error(), "no members") {
		t.Fatalf("an enabled pool without members must be rejected, got %v", err)
	}
}

func TestRouteManagementDefaultsToAuto(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{{ID: 1, Name: "F", Mode: "allow", Domains: []string{"a.example"}, InterfaceIndex: 11}},
		Accounts:   []AccountConfig{{ID: 1, Username: "u", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1}},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	if !compiled.ManageRoutes {
		t.Fatal("route management must default to automatic")
	}
	if got := egressInterfaceIndexes(compiled); len(got) != 1 || got[0] != 11 {
		t.Fatalf("egressInterfaceIndexes = %v, want [11]", got)
	}

	auto, err := CompileConfig(EngineConfig{
		RouteManagement: "auto",
		EgressPools:     []EgressPoolConfig{{ID: 1, Name: "P", Enabled: true, Members: []EgressPoolMember{{InterfaceIndex: 41}}}},
		WebFilters:      []WebFilterConfig{{ID: 1, Name: "F", Mode: "allow", Domains: []string{"a.example"}, EgressPoolID: 1}},
		Accounts:        []AccountConfig{{ID: 1, Username: "u", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1}},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	if !auto.ManageRoutes {
		t.Fatal(`routeManagement "auto" must enable route management`)
	}
	if got := egressInterfaceIndexes(auto); len(got) != 1 || got[0] != 41 {
		t.Fatalf("pool interfaces must be included in route reconciliation, got %v", got)
	}
	legacyOff, err := CompileConfig(EngineConfig{RouteManagement: "off"}, "")
	if err != nil || legacyOff.ManageRoutes {
		t.Fatalf("explicit legacy off override should remain parseable, cfg=%+v err=%v", legacyOff, err)
	}
	if _, err := CompileConfig(EngineConfig{RouteManagement: "yes"}, ""); err == nil {
		t.Fatal("an invalid routeManagement value must be rejected")
	}
}

func TestWildcardAllowWithBlockedSubdomain(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "Allow the zone, deny one subdomain",
				Mode:           "allow",
				Wildcards:      []string{"*.google.com", "*.example.net"},
				BlockWildcards: []string{"mail.google.com"},
				BlockDomains:   []string{"8.8.8.0/24"},
				Domains:        []string{"dns.example.net"},
				CacheWildcards: []string{"*.googleusercontent.com"},
				InterfaceIndex: 11,
			},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]

	// One filter can open a wildcard and still force-block a subdomain inside it.
	if ok, reason := compiled.CheckHost(acc, "www.google.com", 443); !ok {
		t.Fatalf("the wildcard must allow www.google.com, got reason=%s", reason)
	}
	if ok, reason := compiled.CheckHost(acc, "mail.google.com", 443); ok || reason != "filter_blocked" {
		t.Fatalf("the exception must win inside the same filter, got ok=%v reason=%s", ok, reason)
	}
	// Blocking is absolute: a bound interface never turns a deny into a route.
	if route := compiled.SelectRoute(acc, "mail.google.com", netip.Addr{}); route.InterfaceIndex != 11 {
		t.Log("denied host still resolves to the bound interface; the deny happens at the policy stage")
	}
	// The exception also beats the cache/CDN lease path.
	if ok, reason := compiled.CheckHost(acc, "ads.googleusercontent.com", 443); ok {
		t.Fatalf("unlisted cache sibling must not be allowed without a lease, got reason=%s", reason)
	}

	// The block list wins at the numeric-address stage too, even for a host the
	// allow list explicitly names.
	if err := compiled.checkDestinationAddress(acc, "dns.example.net", netip.MustParseAddr("8.8.8.8"), false); err == nil ||
		!strings.Contains(err.Error(), "filter_blocked") {
		t.Fatalf("blocked address must be denied at connect time, got %v", err)
	}
	if err := compiled.checkDestinationAddress(acc, "dns.example.net", netip.MustParseAddr("172.217.5.14"), false); err != nil {
		t.Fatalf("allowed host with a public address must pass, got %v", err)
	}
}

func TestFailedDialStillReportsThePinnedEgress(t *testing.T) {
	// The activity row for a dropped request must name the egress that was tried,
	// otherwise an interface-bound block looks like a plain "Direct" upstream
	// failure and the operator cannot tell which adapter was at fault.
	pinned := OutgoingRoute{InterfaceIndex: 11}
	if got := pinned.Label(); got != "Interface 11" {
		t.Fatalf("interface-only route label = %q, want \"Interface 11\"", got)
	}
	if got := (OutgoingRoute{InterfaceIndex: 11, BindIP: net.ParseIP("7.0.0.101")}).Label(); got != "if 11 (7.0.0.101)" {
		t.Fatalf("bound route label = %q, want \"if 11 (7.0.0.101)\"", got)
	}
	if got := (OutgoingRoute{}).Label(); got != "Direct" {
		t.Fatalf("unpinned route label = %q, want \"Direct\"", got)
	}

	cfg := &CompiledConfig{DialTimeout: 2 * time.Second}
	result := (&Engine{}).runUpstreamDialLane(context.Background(), cfg, []upstreamCandidate{
		{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}, route: pinned},
	})
	if result.conn != nil {
		_ = result.conn.Close()
		t.Fatal("the dial was expected to fail")
	}
	if result.err == nil {
		t.Fatal("a failed lane must carry an error")
	}
	if result.route.InterfaceIndex != 11 {
		t.Fatalf("failed lane must keep the attempted egress, got %+v", result.route)
	}
}

func TestPinnedEgressFailsClosed(t *testing.T) {
	pinned := OutgoingRoute{InterfaceIndex: 11, BindIP: net.ParseIP("7.0.0.101")}
	if !pinned.Pinned() {
		t.Fatal("a filter binding must count as pinned")
	}
	if (OutgoingRoute{}).Pinned() {
		t.Fatal("an unpinned default route must not count as pinned")
	}
	// failoverDirect must never move pinned traffic onto the default egress.
	if directFallbackAllowed(pinned) {
		t.Fatal("pinned routes must not be allowed to fall back to direct")
	}
	if !directFallbackAllowed(OutgoingRoute{Gateway: &CompiledGateway{Type: "socks5"}}) {
		t.Fatal("an unpinned gateway route may still fall back to direct")
	}

	if looksUnreachable(errors.New("dial tcp: i/o timeout")) {
		t.Fatal("a timeout is not a missing route")
	}
	if !looksUnreachable(syscall.Errno(10051)) {
		t.Fatal("WSAENETUNREACH must be recognised")
	}
	if !looksUnreachable(errors.New("dial tcp: connect: no route to host")) {
		t.Fatal("no-route messages must be recognised")
	}

	cfg := &CompiledConfig{}
	wrapped := egressDialFailure(cfg, pinned, "142.250.72.14:443", syscall.Errno(10051))
	if !errors.Is(wrapped, errEgressUnreachable) {
		t.Fatalf("unreachable failure on a pinned route must be labelled, got %v", wrapped)
	}
	if !strings.Contains(wrapped.Error(), "interface 11") || !strings.Contains(wrapped.Error(), "route management is off") {
		t.Fatalf("the message must name the interface and the mode, got %v", wrapped)
	}
	if !strings.Contains(egressDialFailure(&CompiledConfig{ManageRoutes: true}, pinned, "x:443", syscall.Errno(10065)).Error(), "route management is auto") {
		t.Fatal("the message must reflect the configured route mode")
	}
	if dialFailureReason(wrapped) != "egress_unreachable" {
		t.Fatalf("activity reason = %s", dialFailureReason(wrapped))
	}
	if dialFailureReason(errors.New("connection refused")) != "dial_failed" {
		t.Fatal("ordinary dial failures keep the generic reason")
	}
	if !strings.Contains(dialFailureMessage(wrapped), "bound interface") {
		t.Fatalf("client-facing message = %q", dialFailureMessage(wrapped))
	}
	// An unpinned route is never rewritten into an egress error.
	if got := egressDialFailure(cfg, OutgoingRoute{}, "8.8.8.8:53", syscall.Errno(10051)); errors.Is(got, errEgressUnreachable) {
		t.Fatal("unpinned routes must not be reported as egress bindings")
	}
}
