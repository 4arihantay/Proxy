package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestPoolMemberFailover: when the sticky pool member's source address cannot
// carry the connection (adapter down / address missing), the lane must retry a
// sibling member of the same authorized pool instead of failing the request.
func TestPoolMemberFailover(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("loopback listener unavailable in this environment")
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("pong"))
			_ = conn.Close()
		}
	}()

	pool := &CompiledPool{
		ID:       7,
		Name:     "test-pool",
		Strategy: "sticky",
	}
	broken := CompiledPoolMember{BindIP: net.ParseIP("192.0.2.1"), Weight: 1, PoolName: "test-pool"}
	working := CompiledPoolMember{BindIP: net.ParseIP("127.0.0.1"), Weight: 1, PoolName: "test-pool"}
	pool.Members = []CompiledPoolMember{broken, working}
	pool.totalWeight = 2
	// Route through the member.route() path so Pool and PoolName are attached.
	picked := pool.Members[0]
	picked.pool = pool
	route := picked.route()
	if route.Pool == nil {
		t.Fatal("pool member route must carry the pool for failover")
	}

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	addr := &net.TCPAddr{IP: net.ParseIP(host), Port: mustAtoi(portStr)}
	candidates := []upstreamCandidate{{
		addr:   addr,
		route:  route,
		policy: newDestinationPolicy(&CompiledConfig{AllowPrivateIPs: true}, nil, "pool.example", false),
	}}
	eng := &Engine{}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	result := eng.runUpstreamDialLane(ctx, &CompiledConfig{DialTimeout: 4 * time.Second}, candidates)
	if result.err != nil {
		t.Fatalf("failover to sibling member must succeed, got %v (unreachable-shape=%v)", result.err, looksUnreachable(result.err))
	}
	defer result.conn.Close()
	if eng.poolFailovers.Load() != 1 {
		t.Fatalf("poolFailovers=%d, want 1", eng.poolFailovers.Load())
	}
	if result.route.BindIP.String() != "127.0.0.1" {
		t.Fatalf("failed over to wrong member: %v", result.route.BindIP)
	}
	buf := make([]byte, 4)
	_ = result.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFull(result.conn, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("failed-over connection unusable: %q %v", buf, err)
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func mustAtoi(s string) int {
	n := 0
	for _, ch := range s {
		n = n*10 + int(ch-'0')
	}
	return n
}

// TestPoolNoFailoverOnDestinationRefusal: a refused destination must fail the
// same way regardless of egress; rotating members would hide real errors.
func TestPoolNoFailoverOnDestinationRefusal(t *testing.T) {
	// Port 1 on loopback refuses quickly; nothing listens there.
	pool := &CompiledPool{ID: 8, Name: "refuse-pool", Strategy: "sticky"}
	m1 := CompiledPoolMember{BindIP: net.ParseIP("127.0.0.1"), Weight: 1, PoolName: "refuse-pool"}
	m2 := CompiledPoolMember{BindIP: net.ParseIP("127.0.0.1"), Weight: 1, PoolName: "refuse-pool"}
	pool.Members = []CompiledPoolMember{m1, m2}
	pool.totalWeight = 2
	pool.Members[0].pool = pool
	route := pool.Members[0].route()

	candidates := []upstreamCandidate{{
		addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1},
		route:  route,
		policy: newDestinationPolicy(&CompiledConfig{AllowPrivateIPs: true}, nil, "refuse.example", false),
	}}
	eng := &Engine{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := eng.runUpstreamDialLane(ctx, &CompiledConfig{DialTimeout: 3 * time.Second}, candidates)
	if result.err == nil {
		_ = result.conn.Close()
		t.Fatal("dial to a refused port must fail")
	}
	if eng.poolFailovers.Load() != 0 {
		t.Fatal("destination refusal must not count as a pool failover")
	}
}

func TestIfaceResolverByName(t *testing.T) {
	r := newIfaceResolver()
	r.entries = func() ([]net.Interface, error) {
		return []net.Interface{{Index: 42, Name: "Ethernet"}, {Index: 7, Name: "vEthernet (NAT)"}}, nil
	}
	idx, err := r.resolveIndex("ethernet", 0)
	if err != nil || idx != 42 {
		t.Fatalf("case-insensitive name lookup: idx=%d err=%v", idx, err)
	}
	// Renumbering heals after TTL expiry.
	ifaceNow := time.Now()
	r.now = func() time.Time { return ifaceNow }
	r.entries = func() ([]net.Interface, error) {
		return []net.Interface{{Index: 99, Name: "Ethernet"}}, nil
	}
	if idx, _ := r.resolveIndex("Ethernet", 0); idx != 42 {
		t.Fatalf("cached lookup must serve within TTL, got %d", idx)
	}
	ifaceNow = ifaceNow.Add(time.Minute)
	if idx, err := r.resolveIndex("Ethernet", 0); err != nil || idx != 99 {
		t.Fatalf("renumbered adapter must heal: idx=%d err=%v", idx, err)
	}
	if _, err := r.resolveIndex("Missing", 5); !errors.Is(err, errEgressInterfaceMissing) {
		t.Fatalf("missing named adapter must fail closed, got %v", err)
	}
	// Legacy index-only routes keep working.
	if idx, err := r.resolveIndex("", 5); err != nil || idx != 5 {
		t.Fatalf("index fallback: idx=%d err=%v", idx, err)
	}
}

func TestActivityCaptureIsPortalGated(t *testing.T) {
	l := newActivityLog()
	if !l.Monitoring() {
		t.Fatal("a fresh engine must capture activity so the first dashboard load has data")
	}
	l.Blocked("10.0.0.1", "acct", "on.example", 443, "https")
	if len(l.Snapshot()) != 1 {
		t.Fatal("row must be recorded while monitoring")
	}

	// Portal went idle: capture stops AND the backlog is cleared.
	l.SetMonitorTTL(0)
	if l.Monitoring() {
		t.Fatal("ttl 0 must stop capture")
	}
	if len(l.Snapshot()) != 0 {
		t.Fatalf("stopping capture must clear the ring, got %d rows", len(l.Snapshot()))
	}
	live := l.Begin("10.0.0.1", "acct", "off.example", 80, "http")
	if live == nil {
		t.Fatal("untracked handle must still be returned for byte counters")
	}
	live.AddIn(123)
	live.Finish()
	if len(l.Snapshot()) != 0 {
		t.Fatal("traffic while paused must not enter the ring")
	}

	// Portal reopened: capture resumes.
	l.SetMonitorTTL(time.Minute)
	if !l.Monitoring() {
		t.Fatal("ttl refresh must resume capture")
	}
	l.Blocked("10.0.0.1", "acct", "back.example", 443, "https")
	if len(l.Snapshot()) != 1 {
		t.Fatal("rows must be recorded again after resume")
	}
}

func TestAdminActivityMonitorEndpoint(t *testing.T) {
	cfg := regressionConfig()
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	handler := newAdminHandler(eng, func() {})

	call := func(body string, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/activity/monitor", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := call(`{"ttlSeconds":60}`, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated monitor call status=%d", rec.Code)
	}
	if rec := call(`{"ttlSeconds":60}`, "regression-token"); rec.Code != http.StatusOK || !eng.ActivityMonitoring() {
		t.Fatalf("ttl refresh failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(`{"ttlSeconds":0}`, "regression-token"); rec.Code != http.StatusOK || eng.ActivityMonitoring() {
		t.Fatalf("ttl 0 must stop capture: code=%d monitoring=%v", rec.Code, eng.ActivityMonitoring())
	}
	if rec := call(`not-json`, "regression-token"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed body status=%d", rec.Code)
	}
}

func TestHealthPayloadHasLivenessFields(t *testing.T) {
	cfg := regressionConfig()
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	rec := httptest.NewRecorder()
	eng.HealthMap(rec)
	body := rec.Body.String()
	for _, want := range []string{"\"ok\":true", "\"pid\":", "\"version\":", "\"state\":\"running\"", "\"listeners\":", "\"configVersion\":", "\"lastAcceptSecondsAgo\":", "\"maxConnections\":"} {
		if !strings.Contains(body, want) {
			t.Fatalf("health payload missing %s: %s", want, body)
		}
	}
	// Metrics must include the operational counters the dashboard renders.
	rec = httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, eng.MetricsMap())
	body = rec.Body.String()
	for _, want := range []string{"authFailures", "dialFailures", "poolFailovers", "connRejections", "httpRequests", "connectRequests", "socksRequests", "dnsCacheEntries", "goroutines"} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics payload missing %s", want)
		}
	}
}
