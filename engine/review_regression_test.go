package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadConfigStrictSecurityFields(t *testing.T) {
	hash := makeTestHash("secret")
	base := func() map[string]any {
		return map[string]any{
			"version": 1,
			"accounts": []any{map[string]any{
				"id":           1,
				"username":     "alice",
				"passwordHash": hash,
				"enabled":      true,
				"webFilterId":  0,
			}},
		}
	}
	account := func(document map[string]any) map[string]any {
		return document["accounts"].([]any)[0].(map[string]any)
	}
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unknown top-level field", func(document map[string]any) { document["webFilter"] = 1 }},
		{"case-variant private-IP policy field", func(document map[string]any) { document["AllowPrivateIPs"] = true }},
		{"misspelled account filter field", func(document map[string]any) {
			delete(account(document), "webFilterId")
			account(document)["webFilterID"] = 1
		}},
		{"null password hash", func(document map[string]any) { account(document)["passwordHash"] = nil }},
		{"null allowed ports", func(document map[string]any) { account(document)["allowedPorts"] = nil }},
		{"null filter id", func(document map[string]any) { account(document)["webFilterId"] = nil }},
		{"missing password hash", func(document map[string]any) { delete(account(document), "passwordHash") }},
		{"missing filter id", func(document map[string]any) { delete(account(document), "webFilterId") }},
		{"wrong password hash type", func(document map[string]any) { account(document)["passwordHash"] = 7 }},
		{"wrong allowed ports type", func(document map[string]any) { account(document)["allowedPorts"] = "443" }},
		{"wrong filter id type", func(document map[string]any) { account(document)["webFilterId"] = "0" }},
		{"unknown nested listener field", func(document map[string]any) {
			document["listeners"] = map[string]any{"http": map[string]any{"enabled": true, "listen": "127.0.0.1:0", "typo": 1}}
		}},
		{"null accounts", func(document map[string]any) { document["accounts"] = nil }},
		{"explicitly empty allowed ports", func(document map[string]any) { account(document)["allowedPorts"] = []any{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := base()
			test.mutate(document)
			data, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "engine.config.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfigFile(path); err == nil {
				t.Fatal("expected strict config validation to reject the document")
			}
		})
	}

	t.Run("omitted allowed ports remain intentionally unrestricted", func(t *testing.T) {
		document := base()
		document["generatedAt"] = "2026-11-24T00:00:00Z"
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "engine.config.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		compiled, err := LoadConfigFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(compiled.Accounts) != 1 || compiled.Accounts[0].AllowedPorts != nil || !compiled.Accounts[0].PortAllowed(443) {
			t.Fatal("omitted allowedPorts must retain the documented unrestricted behavior")
		}
	})

	t.Run("trailing JSON value", func(t *testing.T) {
		data, err := json.Marshal(base())
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, []byte(" {}")...)
		path := filepath.Join(t.TempDir(), "engine.config.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfigFile(path); err == nil {
			t.Fatal("expected trailing JSON to be rejected")
		}
	})
}

func TestListReferencesAndInlineComments(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rules.txt"), []byte("file.example # comment words\nsecond.example#tail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := regressionConfig()
	cfg.ListsDir = dir
	cfg.WebFilters = []WebFilterConfig{{
		ID:      1,
		Mode:    "allow",
		Lists:   []string{"rules"},
		Domains: []string{"inline.example # comment words"},
	}}
	compiled, err := CompileConfig(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	matcher := compiled.FiltersByID[1].Matcher
	for _, host := range []string{"file.example", "second.example", "inline.example"} {
		if !matcher.Match(host) {
			t.Fatalf("expected %s to match", host)
		}
	}
	for _, host := range []string{"comment", "words", "tail"} {
		if matcher.Match(host) {
			t.Fatalf("inline comment word %q became a rule", host)
		}
	}

	missing := regressionConfig()
	missing.ListsDir = dir
	missing.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"missing-list"}}}
	if _, err := CompileConfig(missing, dir); err == nil {
		t.Fatal("a missing non-.txt WebFilter.Lists reference must not become a domain")
	}
	missingGlobal := regressionConfig()
	missingGlobal.ListsDir = dir
	missingGlobal.GlobalBlockList = []string{"missing-block"}
	if _, err := CompileConfig(missingGlobal, dir); err == nil {
		t.Fatal("a missing global block-list reference must not become a domain")
	}

	inline := regressionConfig()
	inline.Lists = map[string][]string{"trusted": {"allowed.example # comment words"}}
	inline.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"trusted"}}}
	inlineCompiled, err := CompileConfig(inline, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !inlineCompiled.FiltersByID[1].Matcher.Match("allowed.example") || inlineCompiled.FiltersByID[1].Matcher.Match("comment") {
		t.Fatal("inline list values must strip comments before tokenization")
	}
}

func TestPasswordlessRangeBreadth(t *testing.T) {
	tests := []struct {
		name    string
		low     string
		high    string
		wantErr bool
	}{
		{"whole IPv4 family", "0.0.0.0", "255.255.255.255", true},
		{"nearly whole IPv4 family", "0.0.0.0", "255.255.255.254", true},
		{"IPv4 /8", "10.0.0.0", "10.255.255.255", true},
		{"IPv4 /16", "192.168.0.0", "192.168.255.255", false},
		{"tiny IPv4 range crossing a /16 boundary", "192.167.255.255", "192.168.0.0", false},
		{"whole IPv6 family", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"IPv6 /32", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"IPv6 /64", "fd00::", "fd00::ffff:ffff:ffff:ffff", false},
		{"tiny IPv6 range crossing a /64 boundary", "ffff:ffff:ffff:fffe:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff::", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := regressionConfig()
			cfg.Accounts = []AccountConfig{{ID: 1, Username: "open", Enabled: true, IPLow: test.low, IPHigh: test.high}}
			_, err := CompileConfig(cfg, "")
			if (err != nil) != test.wantErr {
				t.Fatalf("CompileConfig error=%v, wantErr=%v", err, test.wantErr)
			}
		})
	}
}

func TestIPv6PasswordlessPrecedence(t *testing.T) {
	accounts := map[int]AccountConfig{
		1: {ID: 1, Username: "broad", Enabled: true, IPLow: "2001:db8:0:1::", IPHigh: "2001:db8:0:1:ffff:ffff:ffff:ffff"},
		2: {ID: 2, Username: "narrow", Enabled: true, IPLow: "2001:db8:0:1:2::", IPHigh: "2001:db8:0:1:2:ffff:ffff:ffff"},
		3: {ID: 3, Username: "single", Enabled: true, IPLow: "2001:db8:0:1:2::1", IPHigh: "2001:db8:0:1:2::1"},
	}
	for _, order := range [][]int{{1, 2, 3}, {3, 2, 1}, {2, 1, 3}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			cfg := regressionConfig()
			for _, id := range order {
				cfg.Accounts = append(cfg.Accounts, accounts[id])
			}
			compiled, err := CompileConfig(cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			selected, needsAuth, ok := compiled.Authenticate(netip.MustParseAddr("2001:db8:0:1:2::1"), "", "", "http")
			if !ok || needsAuth || selected == nil || selected.ID != 3 {
				t.Fatalf("order %v selected account=%v needsAuth=%v ok=%v", order, selected, needsAuth, ok)
			}
		})
	}

	equalOverlap := map[int]AccountConfig{
		1: {ID: 1, Username: "lower", Enabled: true, IPLow: "2001:db8::", IPHigh: "2001:db8::ff"},
		2: {ID: 2, Username: "shifted", Enabled: true, IPLow: "2001:db8::80", IPHigh: "2001:db8::17f"},
	}
	for _, order := range [][]int{{1, 2}, {2, 1}} {
		t.Run(fmt.Sprint("equal-overlap", order), func(t *testing.T) {
			cfg := regressionConfig()
			for _, id := range order {
				cfg.Accounts = append(cfg.Accounts, equalOverlap[id])
			}
			compiled, err := CompileConfig(cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			selected, needsAuth, ok := compiled.Authenticate(netip.MustParseAddr("2001:db8::c0"), "", "", "http")
			if !ok || needsAuth || selected == nil || selected.ID != 1 {
				t.Fatalf("equal-width overlap was order-dependent: account=%v needsAuth=%v ok=%v", selected, needsAuth, ok)
			}
		})
	}

	narrowLow := netip.MustParseAddr("3::1")
	narrowHigh := netip.MustParseAddr("3::2")
	broadLow := netip.MustParseAddr("1::")
	broadHigh := netip.MustParseAddr("2::")
	if !ipRangeSpanLess(narrowLow, narrowHigh, broadLow, broadHigh) {
		t.Fatal("IPv6 precedence must compare the full 128-bit span, including the high word")
	}
}

func TestParsedBodiesPreserveFramingAndBufferedBytes(t *testing.T) {
	tests := []struct {
		name            string
		chunkedRequest  bool
		chunkedResponse bool
	}{
		{"content length both directions", false, false},
		{"chunked request", true, false},
		{"chunked response with trailer", false, true},
		{"chunked both directions", true, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := "parser-buffered-body-" + strings.Repeat("x", 1024)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != payload {
					http.Error(w, "request body framing mismatch", http.StatusBadRequest)
					return
				}
				response := []byte("ok:" + string(body))
				if test.chunkedResponse {
					w.Header().Set("Trailer", "X-Backend-Trailer")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("ok:"))
					w.(http.Flusher).Flush()
					w.Header().Set("X-Backend-Trailer", "done")
					_, _ = w.Write(body)
					return
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(response)))
				_, _ = w.Write(response)
			}))
			defer backend.Close()
			backendAddr := strings.TrimPrefix(backend.URL, "http://")
			_, portString, _ := net.SplitHostPort(backendAddr)
			port, _ := strconv.Atoi(portString)

			cfg := regressionConfig()
			cfg.AllowPrivateIPs = true
			cfg.Accounts = []AccountConfig{regressionOpenAccount(port)}
			compiled, err := CompileConfig(cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			eng := NewEngine(compiled, "")
			proxyAddr := startRegressionProxy(t, eng)
			conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var request string
			if test.chunkedRequest {
				request = fmt.Sprintf("POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n%x\r\n%s\r\n0\r\nX-Checksum: yes\r\n\r\n", backendAddr, backendAddr, len(payload), payload)
			} else {
				request = fmt.Sprintf("POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", backendAddr, backendAddr, len(payload), payload)
			}
			if err := writeAllRegression(conn, []byte(request)); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "ok:"+payload {
				t.Fatalf("unexpected relayed response: status=%d bytes=%d err=%v", resp.StatusCode, len(body), err)
			}
		})
	}
}

func TestExpectContinueAndInformationalResponses(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendAddr := backend.Addr().String()
	_, portString, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portString)
	backendDone := make(chan error, 1)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			backendDone <- err
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			backendDone <- err
			return
		}
		if req.Header.Get("Expect") != "" {
			backendDone <- errors.New("proxy forwarded Expect after acknowledging it locally")
			return
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			backendDone <- err
			return
		}
		if string(body) != "upload-after-continue" {
			backendDone <- fmt.Errorf("unexpected upload %q", body)
			return
		}
		_, err = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply")
		backendDone <- err
	}()

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Accounts = []AccountConfig{regressionOpenAccount(port)}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := "upload-after-continue"
	_, err = fmt.Fprintf(conn, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", backendAddr, backendAddr, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusContinue {
		t.Fatalf("expected local 100 Continue before upload: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	if err := writeAllRegression(conn, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusEarlyHints {
		t.Fatalf("expected forwarded 103 response: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "reply" {
		t.Fatalf("unexpected final response: status=%d body=%q err=%v", resp.StatusCode, body, err)
	}
	select {
	case err := <-backendDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not finish")
	}
}

func TestMixedFamilyDialFailureReturnsBadGateway(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()
	_, portString, _ := net.SplitHostPort(closedAddr)
	port, _ := strconv.Atoi(portString)

	tests := []struct {
		name       string
		blocked    []string
		wantStatus int
	}{
		{"denied primary and failed fallback", []string{"127.0.0.1"}, http.StatusBadGateway},
		{"all answers denied", []string{"127.0.0.0/8", "::1/128"}, http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := regressionConfig()
			cfg.AllowPrivateIPs = true
			cfg.Lists = map[string][]string{"blocked": test.blocked}
			cfg.GlobalBlockList = []string{"blocked"}
			cfg.Accounts = []AccountConfig{regressionOpenAccount(port)}
			compiled, err := CompileConfig(cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			eng := NewEngine(compiled, "")
			eng.resolveAddrList = func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}}, nil
			}
			proxyAddr := startRegressionProxy(t, eng)
			conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			target := net.JoinHostPort("mixed.example", strconv.Itoa(port))
			_, _ = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != test.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, test.wantStatus)
			}
		})
	}
}

func TestCIDROnlyFilterSelectsResolvedEgress(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("second loopback address is unavailable: %v", err)
	}
	_ = probe.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		_, _ = io.WriteString(w, host)
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	_, portString, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portString)

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.DefaultOutgoingIP = "127.0.0.1"
	cfg.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Domains: []string{"127.0.0.0/8"}, OutgoingIP: "127.0.0.2"}}
	account := regressionOpenAccount(port)
	account.WebFilterID = 1
	cfg.Accounts = []AccountConfig{account}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	selected := compiled.Accounts[0]
	if got := compiled.SelectOutgoingIP(selected, "backend.example"); got == nil || got.String() != "127.0.0.1" {
		t.Fatalf("hostname-only selection=%v, want default route", got)
	}
	if got := compiled.SelectOutgoingIPAddr(selected, "backend.example", netip.MustParseAddr("127.0.0.1")); got == nil || got.String() != "127.0.0.2" {
		t.Fatalf("resolved CIDR selection=%v, want filter route", got)
	}

	eng := NewEngine(compiled, "")
	eng.resolveAddrList = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	proxyAddr := startRegressionProxy(t, eng)
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	target := net.JoinHostPort("backend.example", strconv.Itoa(port))
	_, _ = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "127.0.0.2" {
		t.Fatalf("CIDR route was not selected before egress: status=%d source=%q err=%v", resp.StatusCode, body, err)
	}
}

type reviewAuthResult struct {
	needsAuth bool
	ok        bool
}

func fillReviewAuthSlots(t *testing.T, eng *Engine) {
	t.Helper()
	for i := 0; i < maxAuthVerifyConcurrency; i++ {
		eng.authLimiter.slots <- struct{}{}
	}
}

func drainReviewAuthSlots(eng *Engine) {
	for i := 0; i < maxAuthVerifyConcurrency; i++ {
		select {
		case <-eng.authLimiter.slots:
		default:
			return
		}
	}
}

func reviewInFlight(eng *Engine) int {
	cfg := eng.Config()
	if cfg.authThrottle == nil {
		return 0
	}
	cfg.authThrottle.mu.Lock()
	defer cfg.authThrottle.mu.Unlock()
	total := 0
	for _, bucket := range cfg.authThrottle.buckets {
		total += bucket.inFlight
	}
	return total
}

func waitReviewInFlight(t *testing.T, eng *Engine, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if reviewInFlight(eng) == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("in-flight auth reservations=%d, want %d", reviewInFlight(eng), want)
}

func TestConcurrentAuthReservationsPrecedeVerification(t *testing.T) {
	cfg := regressionConfig()
	cfg.Accounts = []AccountConfig{regressionPasswordAccount(1, "alice", makeTestHash("secret"))}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	defer func() {
		eng.shutdownCancel()
		drainReviewAuthSlots(eng)
		eng.CloseAll()
	}()
	fillReviewAuthSlots(t, eng)

	attempts := authFailureLimit + 5
	results := make(chan reviewAuthResult, attempts)
	clientIP := netip.MustParseAddr("203.0.113.50")
	for i := 0; i < attempts; i++ {
		go func() {
			_, needsAuth, ok := eng.Authenticate(compiled, clientIP, "alice", "wrong", "http")
			results <- reviewAuthResult{needsAuth: needsAuth, ok: ok}
		}()
	}
	waitReviewInFlight(t, eng, authFailureLimit)
	compiled.authThrottle.mu.Lock()
	bucket := compiled.authThrottle.buckets[authThrottleKey(clientIP)]
	reserved := bucket != nil && bucket.inFlight == authFailureLimit && bucket.failures == 0
	blocked := bucket != nil && bucket.blockedUntil.After(time.Now())
	compiled.authThrottle.mu.Unlock()
	if !reserved || !blocked {
		t.Fatal("concurrent attempts were not reserved and locked before verification")
	}
	select {
	case result := <-results:
		if result.ok || !result.needsAuth {
			t.Fatalf("excess attempt was not rejected: %+v", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("excess concurrent attempt did not return")
	}
	if err := eng.Shutdown(time.Second); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < attempts; i++ {
		select {
		case result := <-results:
			if result.ok || !result.needsAuth {
				t.Fatalf("cancelled attempt result=%+v", result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("auth limiter wait was not cancelled by shutdown")
		}
	}
	drainReviewAuthSlots(eng)
}

func TestAuthLimiterSharedAcrossReloadAndShutdown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "engine.config.json")
	cfg := regressionConfig()
	cfg.Accounts = []AccountConfig{regressionPasswordAccount(1, "alice", makeTestHash("secret"))}
	writeRegressionConfig(t, path, cfg)
	compiled, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, path)
	defer func() {
		eng.shutdownCancel()
		drainReviewAuthSlots(eng)
		eng.CloseAll()
	}()
	fillReviewAuthSlots(t, eng)

	const perSnapshot = 8
	results := make(chan reviewAuthResult, perSnapshot*2)
	startAttempts := func(snapshot *CompiledConfig, base int) {
		for i := 0; i < perSnapshot; i++ {
			clientIP := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", base+i))
			go func() {
				_, needsAuth, ok := eng.Authenticate(snapshot, clientIP, "alice", "wrong", "http")
				results <- reviewAuthResult{needsAuth: needsAuth, ok: ok}
			}()
		}
	}
	oldSnapshot := eng.Config()
	startAttempts(oldSnapshot, 1)
	waitReviewInFlight(t, eng, perSnapshot)

	cfg.Version = 2
	writeRegressionConfig(t, path, cfg)
	if err := eng.Reload(); err != nil {
		t.Fatal(err)
	}
	newSnapshot := eng.Config()
	if newSnapshot == oldSnapshot || newSnapshot.authThrottle != oldSnapshot.authThrottle {
		t.Fatal("reload did not retain the engine-wide per-IP attempt budget")
	}
	startAttempts(newSnapshot, 20)
	waitReviewInFlight(t, eng, perSnapshot*2)
	if err := eng.Shutdown(time.Second); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < perSnapshot*2; i++ {
		select {
		case result := <-results:
			if result.ok || !result.needsAuth {
				t.Fatalf("cancelled reload attempt result=%+v", result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("old or new snapshot retained an uncancellable limiter wait")
		}
	}
	drainReviewAuthSlots(eng)
}

type reviewTemporaryAcceptError struct{}

func (reviewTemporaryAcceptError) Error() string   { return "temporary accept error" }
func (reviewTemporaryAcceptError) Timeout() bool   { return false }
func (reviewTemporaryAcceptError) Temporary() bool { return true }

type reviewScriptedAddr string

func (address reviewScriptedAddr) Network() string { return "scripted" }
func (address reviewScriptedAddr) String() string  { return string(address) }

type reviewScriptedListener struct {
	mu    sync.Mutex
	steps []error
	calls []time.Time
}

func (listener *reviewScriptedListener) Accept() (net.Conn, error) {
	listener.mu.Lock()
	defer listener.mu.Unlock()
	listener.calls = append(listener.calls, time.Now())
	if len(listener.steps) == 0 {
		return nil, net.ErrClosed
	}
	step := listener.steps[0]
	listener.steps = listener.steps[1:]
	return nil, step
}

func (listener *reviewScriptedListener) Close() error { return nil }
func (listener *reviewScriptedListener) Addr() net.Addr {
	return reviewScriptedAddr("scripted")
}

func TestAcceptLoopRetriesTemporaryErrors(t *testing.T) {
	compiled, err := CompileConfig(regressionConfig(), "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	defer eng.CloseAll()
	listener := &reviewScriptedListener{steps: []error{
		reviewTemporaryAcceptError{},
		nil, // A successful accept resets backoff.
		reviewTemporaryAcceptError{},
		reviewTemporaryAcceptError{},
		errors.New("permanent accept error"),
	}}
	acceptProxyConnections(eng, listener)
	listener.mu.Lock()
	calls := append([]time.Time(nil), listener.calls...)
	listener.mu.Unlock()
	if len(calls) != 5 {
		t.Fatalf("Accept calls=%d, want temporary errors retried before permanent exit", len(calls))
	}
	if calls[1].Sub(calls[0]) < initialAcceptBackoff/2 || calls[3].Sub(calls[2]) < initialAcceptBackoff/2 || calls[4].Sub(calls[3]) < initialAcceptBackoff {
		t.Fatalf("accept retries did not use bounded increasing backoff: %v", calls)
	}
}

func TestHTTPUpgradeRejectedBeforeDial(t *testing.T) {
	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Accounts = []AccountConfig{regressionOpenAccount(80)}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	resolved := make(chan string, 1)
	eng.resolveAddrList = func(_ context.Context, host string) ([]net.IPAddr, error) {
		select {
		case resolved <- host:
		default:
		}
		return nil, errors.New("upgrade request reached upstream resolution")
	}
	proxyAddr := startRegressionProxy(t, eng)

	tests := []struct {
		name    string
		headers string
	}{
		{"standard websocket", "Upgrade: websocket\r\nConnection: Upgrade\r\n"},
		{"connection token list", "Upgrade: h2c\r\nConnection: keep-alive, UpGrAdE\r\n"},
		{"connection only", "Connection: Upgrade\r\n"},
		{"upgrade only", "Upgrade: websocket\r\n"},
		{"multiple connection fields", "Connection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			request := fmt.Sprintf("GET http://upgrade.invalid/ HTTP/1.1\r\nHost: upgrade.invalid\r\n%s\r\n", test.headers)
			if err := writeAllRegression(conn, []byte(request)); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("expected explicit upgrade rejection: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusNotImplemented {
				t.Fatalf("expected 501 for unsupported upgrade, got %d: %s", resp.StatusCode, body)
			}
			if string(body) != "HTTP Upgrade requests are not supported" {
				t.Fatalf("unclear upgrade rejection: %q", body)
			}
			if !resp.Close {
				t.Fatal("upgrade rejection must close the client connection")
			}
		})
	}
	select {
	case host := <-resolved:
		t.Fatalf("upgrade request reached dialing path for %q", host)
	default:
	}
}

func TestAdminShutdownFlushesResponseBeforeCallback(t *testing.T) {
	cfg := regressionConfig()
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	defer eng.CloseAll()
	callbackDone := make(chan struct{})
	handler := newAdminHandler(eng, func() { close(callbackDone) })
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/admin/shutdown", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !recorder.Flushed {
		t.Fatalf("shutdown acknowledgment was not flushed: status=%d flushed=%v", recorder.Code, recorder.Flushed)
	}
	select {
	case <-callbackDone:
	case <-time.After(time.Second):
		t.Fatal("shutdown callback was not invoked")
	}
}

type reviewShutdownStalledConn struct {
	unblock <-chan struct{}
}

func (conn *reviewShutdownStalledConn) Read([]byte) (int, error) {
	<-conn.unblock
	return 0, io.EOF
}

func (conn *reviewShutdownStalledConn) Write(p []byte) (int, error) { return len(p), nil }
func (conn *reviewShutdownStalledConn) Close() error                { return nil }
func (conn *reviewShutdownStalledConn) LocalAddr() net.Addr         { return reviewScriptedAddr("local") }
func (conn *reviewShutdownStalledConn) RemoteAddr() net.Addr        { return reviewScriptedAddr("remote") }
func (conn *reviewShutdownStalledConn) SetDeadline(time.Time) error { return nil }
func (conn *reviewShutdownStalledConn) SetReadDeadline(time.Time) error {
	return nil
}
func (conn *reviewShutdownStalledConn) SetWriteDeadline(time.Time) error {
	return nil
}

func TestShutdownForceCloseSettleStaysWithinDeadline(t *testing.T) {
	compiled, err := CompileConfig(regressionConfig(), "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	defer eng.CloseAll()
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	release := func() { unblockOnce.Do(func() { close(unblock) }) }
	t.Cleanup(release)
	conn := &reviewShutdownStalledConn{unblock: unblock}
	if !eng.acquireConn(conn) {
		t.Fatal("engine refused test connection")
	}
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		defer eng.releaseConn(conn)
		_, _ = conn.Read(make([]byte, 1))
	}()

	const drainTimeout = 50 * time.Millisecond
	started := time.Now()
	if err := eng.Shutdown(drainTimeout); !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("expected bounded force-close timeout, got %v", err)
	}
	// A broad ceiling catches the former extra one-second settle wait without
	// making this short regression test depend on a tight scheduling threshold.
	if elapsed := time.Since(started); elapsed > 750*time.Millisecond {
		t.Fatalf("shutdown exceeded its drain/force-close/settle deadline: %v", elapsed)
	}
	if active := eng.activeConns.Load(); active != 1 {
		t.Fatalf("test handler unexpectedly settled after Close: active=%d", active)
	}
	release()
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("test handler did not settle after release")
	}
	waitRegressionActive(t, eng, 0, time.Second)
}
