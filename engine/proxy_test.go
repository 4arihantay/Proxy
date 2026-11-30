package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestHash(password string) string {
	const iters = 100000
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	derived := pbkdf2SHA256([]byte(password), salt, iters, 32)
	return fmt.Sprintf("pbkdf2$sha256$%d$%s$%s", iters, hex.EncodeToString(salt), hex.EncodeToString(derived))
}

func TestHostMatcher(t *testing.T) {
	m := NewHostMatcher([]string{
		"example.com",
		"*.wildcard.net",
		"10.0.0.0/8",
		"192.168.10.5",
	})
	if !m.Match("example.com") || !m.Match("sub.example.com") || !m.Match("EXAMPLE.com.") {
		t.Fatal("expected example.com and subdomains to match")
	}
	if m.Match("notexample.com") {
		t.Fatal("must not match notexample.com")
	}
	if !m.Match("foo.wildcard.net") || !m.Match("wildcard.net") {
		t.Fatal("expected wildcard.net and foo.wildcard.net to match")
	}
	if !m.MatchAddr(netip.MustParseAddr("10.20.30.40")) {
		t.Fatal("expected 10.20.30.40 to match 10.0.0.0/8")
	}
	if m.MatchAddr(netip.MustParseAddr("11.0.0.1")) {
		t.Fatal("must not match 11.0.0.1")
	}
	if !m.MatchAddr(netip.MustParseAddr("192.168.10.5")) {
		t.Fatal("expected 192.168.10.5 to match")
	}
}

func TestPBKDF2VerificationAndCache(t *testing.T) {
	stored := makeTestHash("secret")
	cache := newAuthCache(60e9, 32)
	if !VerifyPasswordHash(stored, "secret", cache, "alice") {
		t.Fatal("expected VerifyPasswordHash to accept correct password")
	}
	// Second call hits cache
	if !VerifyPasswordHash(stored, "secret", cache, "alice") {
		t.Fatal("expected cached VerifyPasswordHash to succeed")
	}
	if VerifyPasswordHash(stored, "wrong-password", cache, "alice") {
		t.Fatal("expected VerifyPasswordHash to reject wrong password")
	}
}

func TestIPRangeMatching(t *testing.T) {
	acc := AccountConfig{
		ID:       1,
		Username: "01 (Nishil)",
		Enabled:  true,
		IPLow:    "192.168.10.41",
		IPHigh:   "192.168.10.41",
	}
	cfg, err := CompileConfig(EngineConfig{
		Accounts: []AccountConfig{acc},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	ca := cfg.Accounts[0]
	if !ca.MatchesClientIP(netip.MustParseAddr("192.168.10.41")) {
		t.Fatal("expected 192.168.10.41 to match")
	}
	if ca.MatchesClientIP(netip.MustParseAddr("192.168.10.42")) {
		t.Fatal("expected 192.168.10.42 NOT to match")
	}
}

func TestAuthenticateIPAndBasic(t *testing.T) {
	hashPass := makeTestHash("my-secret-pass")
	cfg, err := CompileConfig(EngineConfig{
		Lists: map[string][]string{
			"Allow":     {"usa.gov"},
			"usa-sites": {"us-site.example"},
		},
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "Allow", Mode: "allow", Lists: []string{"Allow.txt"}},
			{ID: 2, Name: "USA", Mode: "allow", Lists: []string{"usa-sites.txt"}, OutgoingIP: "192.168.10.3"},
		},
		Accounts: []AccountConfig{
			{
				ID:           1,
				Username:     "01 (Nishil)",
				PasswordHash: hashPass,
				Enabled:      true,
				IPLow:        "192.168.10.41",
				IPHigh:       "192.168.10.41",
				WebFilterID:  1,
			},
			{
				ID:          2,
				Username:    "03 ASE",
				Enabled:     true,
				IPLow:       "192.168.10.0",
				IPHigh:      "192.168.10.254",
				OutgoingIP:  "192.168.10.2",
				WebFilterID: 2,
			},
			{
				ID:           3,
				Username:     "remote-user",
				PasswordHash: hashPass,
				Enabled:      true,
			},
		},
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. LAN IP 192.168.10.100 without password -> matches passwordless 03 ASE
	acc, needsAuth, ok := cfg.Authenticate(netip.MustParseAddr("192.168.10.100"), "", "", "http")
	if !ok || needsAuth || acc == nil || acc.Username != "03 ASE" {
		t.Fatalf("expected 192.168.10.100 to match 03 ASE, got ok=%v needsAuth=%v acc=%v", ok, needsAuth, acc)
	}

	// 2. Unlisted IP 10.0.0.5 without password -> requires auth because remote-user accepts any IP with password
	_, needsAuth, ok = cfg.Authenticate(netip.MustParseAddr("10.0.0.5"), "", "", "http")
	if ok || !needsAuth {
		t.Fatalf("expected unlisted IP to require auth, got ok=%v needsAuth=%v", ok, needsAuth)
	}

	// 3. Correct Basic auth for 01 (Nishil) from 192.168.10.41
	acc, needsAuth, ok = cfg.Authenticate(netip.MustParseAddr("192.168.10.41"), "01 (Nishil)", "my-secret-pass", "http")
	if !ok || needsAuth || acc == nil || acc.Username != "01 (Nishil)" {
		t.Fatalf("expected valid Basic auth to succeed, got ok=%v needsAuth=%v", ok, needsAuth)
	}

	// 4. Correct Basic auth for 01 (Nishil) from WRONG IP -> rejected
	_, _, ok = cfg.Authenticate(netip.MustParseAddr("10.0.0.5"), "01 (Nishil)", "my-secret-pass", "http")
	if ok {
		t.Fatal("expected IP-restricted account to fail from non-matching IP")
	}

	// 5. Wrong Basic auth -> fails with needsAuth
	_, needsAuth, ok = cfg.Authenticate(netip.MustParseAddr("192.168.10.41"), "01 (Nishil)", "bad-pass", "http")
	if ok || !needsAuth {
		t.Fatalf("expected bad password to fail with needsAuth=true")
	}

	// 6. Egress IP selection: account outgoingIP takes priority. Filter routes
	// are scoped to the account assigned that filter, never selected globally.
	bindIP := cfg.SelectOutgoingIP(cfg.Accounts[1], "example.org")
	if bindIP == nil || bindIP.String() != "192.168.10.2" {
		t.Fatalf("expected outgoing IP 192.168.10.2 for 03 ASE, got %v", bindIP)
	}
	crossAccountRoute := cfg.SelectOutgoingIP(cfg.Accounts[0], "sub.us-site.example")
	if crossAccountRoute != nil {
		t.Fatalf("account 01 must not use account 03's filter route, got %v", crossAccountRoute)
	}
	assignedAccount := *cfg.Accounts[1]
	assignedAccount.OutgoingIP = nil
	routeIP := cfg.SelectOutgoingIP(&assignedAccount, "sub.us-site.example")
	if routeIP == nil || routeIP.String() != "192.168.10.3" {
		t.Fatalf("expected assigned filter route IP 192.168.10.3, got %v", routeIP)
	}
}

func TestCheckHostAllowBlock(t *testing.T) {
	cfg, err := CompileConfig(EngineConfig{
		Lists: map[string][]string{
			"Allow": {"usa.gov", "*.india.gov.in"},
			"Block": {"ads.blocked.net"},
		},
		GlobalBlockList: []string{"Block.txt"},
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "Allow", Mode: "allow", Lists: []string{"Allow.txt"}},
			{ID: 2, Name: "BlockSocial", Mode: "block", Lists: []string{"Block.txt"}},
		},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	accAllow := &CompiledAccount{ID: 1, WebFilterID: 1}
	if allowed, _ := cfg.CheckHost(accAllow, "usa.gov", 443); !allowed {
		t.Fatal("expected usa.gov to be allowed by allow filter")
	}
	if allowed, _ := cfg.CheckHost(accAllow, "portal.india.gov.in", 443); !allowed {
		t.Fatal("expected portal.india.gov.in to be allowed by wildcard allow filter")
	}
	if allowed, reason := cfg.CheckHost(accAllow, "other.com", 443); allowed || reason != "filter_not_allowed" {
		t.Fatalf("expected other.com to be denied by allow filter, got allowed=%v reason=%s", allowed, reason)
	}
	if allowed, reason := cfg.CheckHost(accAllow, "ads.blocked.net", 443); allowed || reason != "global_block" {
		t.Fatalf("expected ads.blocked.net to be blocked globally, got allowed=%v reason=%s", allowed, reason)
	}

	accBlock := &CompiledAccount{ID: 2, WebFilterID: 2}
	if allowed, _ := cfg.CheckHost(accBlock, "example.com", 443); !allowed {
		t.Fatal("expected example.com to be allowed under block filter")
	}
	if allowed, reason := cfg.CheckHost(accBlock, "ads.blocked.net", 443); allowed || reason != "global_block" {
		t.Fatalf("expected ads.blocked.net to be blocked, got allowed=%v reason=%s", allowed, reason)
	}
}

func TestCheckHostBlockWithinAllow(t *testing.T) {
	cfg, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "GoogleOnly",
				Mode:           "allow",
				Domains:        []string{"google.com"},
				Wildcards:      []string{"*.google.com"},
				BlockDomains:   []string{},
				BlockWildcards: []string{"mail.google.com", "photos.google.com", "*.chat.google.com"},
			},
		},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	acc := &CompiledAccount{ID: 1, WebFilterID: 1}
	if allowed, _ := cfg.CheckHost(acc, "google.com", 443); !allowed {
		t.Fatal("expected google.com to be allowed")
	}
	if allowed, _ := cfg.CheckHost(acc, "www.google.com", 443); !allowed {
		t.Fatal("expected www.google.com to be allowed by wildcard")
	}
	if allowed, reason := cfg.CheckHost(acc, "mail.google.com", 443); allowed || reason != "filter_blocked" {
		t.Fatalf("expected mail.google.com to be blocked, got allowed=%v reason=%s", allowed, reason)
	}
	if allowed, reason := cfg.CheckHost(acc, "photos.google.com", 443); allowed || reason != "filter_blocked" {
		t.Fatalf("expected photos.google.com to be blocked, got allowed=%v reason=%s", allowed, reason)
	}
	if allowed, reason := cfg.CheckHost(acc, "team.chat.google.com", 443); allowed || reason != "filter_blocked" {
		t.Fatalf("expected team.chat.google.com to be blocked by wildcard block, got allowed=%v reason=%s", allowed, reason)
	}
	// Also verify a block-mode filter can use block rules directly.
	cfg2, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{ID: 1, Name: "Open", Mode: "block", BlockDomains: []string{"evil.com"}},
		},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	acc2 := &CompiledAccount{ID: 1, WebFilterID: 1}
	if allowed, _ := cfg2.CheckHost(acc2, "example.com", 443); !allowed {
		t.Fatal("expected example.com to be allowed under block-mode filter")
	}
	if allowed, reason := cfg2.CheckHost(acc2, "evil.com", 443); allowed || reason != "filter_blocked" {
		t.Fatalf("expected evil.com to be blocked, got allowed=%v reason=%s", allowed, reason)
	}
}

func TestMultiFilterAccountAndInterfaceRouting(t *testing.T) {
	cfg, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "GeneralOffice",
				Mode:           "allow",
				Wildcards:      []string{"*.google.com"},
				BlockWildcards: []string{"mail.google.com"},
				OutgoingIP:     "192.168.10.15",
				InterfaceIndex: 2,
			},
			{
				ID:             2,
				Name:           "USASites",
				Mode:           "allow",
				Wildcards:      []string{"*.us-bank.com"},
				OutgoingIP:     "10.8.0.2",
				InterfaceIndex: 12,
			},
		},
		Accounts: []AccountConfig{
			{
				ID:           1,
				Username:     "floor1-lan",
				PasswordHash: "",
				Networks:     []string{"192.168.10.0/24"},
				Enabled:      true,
				WebFilterID:  1,
				WebFilterIDs: []int{1, 2},
			},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := cfg.Accounts[0]

	// 1. CheckHost evaluations
	if allowed, _ := cfg.CheckHost(acc, "www.google.com", 443); !allowed {
		t.Fatal("expected www.google.com to be allowed under filter 1")
	}
	if allowed, _ := cfg.CheckHost(acc, "portal.us-bank.com", 443); !allowed {
		t.Fatal("expected portal.us-bank.com to be allowed under filter 2")
	}
	if allowed, reason := cfg.CheckHost(acc, "mail.google.com", 443); allowed || reason != "filter_blocked" {
		t.Fatalf("expected mail.google.com to be blocked, got allowed=%v reason=%s", allowed, reason)
	}
	if allowed, reason := cfg.CheckHost(acc, "random.org", 443); allowed || reason != "filter_not_allowed" {
		t.Fatalf("expected random.org to be not allowed, got allowed=%v reason=%s", allowed, reason)
	}

	// 2. SelectRoute evaluations (verifying interface binding!)
	r1 := cfg.SelectRoute(acc, "www.google.com", netip.Addr{})
	if r1.InterfaceIndex != 2 || r1.BindIP.String() != "192.168.10.15" {
		t.Fatalf("expected google.com to route via ifindex 2 / 192.168.10.15, got ifindex=%d ip=%v", r1.InterfaceIndex, r1.BindIP)
	}

	r2 := cfg.SelectRoute(acc, "portal.us-bank.com", netip.Addr{})
	if r2.InterfaceIndex != 12 || r2.BindIP.String() != "10.8.0.2" {
		t.Fatalf("expected us-bank.com to route via ifindex 12 / 10.8.0.2, got ifindex=%d ip=%v", r2.InterfaceIndex, r2.BindIP)
	}
}

func TestRouteOnlyFilterSelectsEgressWithoutPolicy(t *testing.T) {
	cfg, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "USASites",
				Mode:           "route",
				Wildcards:      []string{"*.us-bank.com"},
				OutgoingIP:     "10.8.0.2",
				InterfaceIndex: 12,
			},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "floor1-lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := cfg.Accounts[0]

	// Route-only filters carry no allow/block policy: unrelated hosts stay permitted.
	if allowed, reason := cfg.CheckHost(acc, "unrelated.example.org", 443); !allowed {
		t.Fatalf("expected unrelated host to be permitted under route-only filter, got allowed=%v reason=%s", allowed, reason)
	}
	if allowed, _ := cfg.CheckHost(acc, "portal.us-bank.com", 443); !allowed {
		t.Fatal("expected matched host to be permitted under route-only filter")
	}

	// Only matched destinations egress via the pinned interface; everything else
	// keeps the default route.
	r := cfg.SelectRoute(acc, "portal.us-bank.com", netip.Addr{})
	if r.InterfaceIndex != 12 || r.BindIP.String() != "10.8.0.2" {
		t.Fatalf("expected us-bank.com to route via ifindex 12 / 10.8.0.2, got ifindex=%d ip=%v", r.InterfaceIndex, r.BindIP)
	}
	def := cfg.SelectRoute(acc, "unrelated.example.org", netip.Addr{})
	if def.InterfaceIndex != 0 || def.BindIP != nil {
		t.Fatalf("expected unrelated host to keep the default route, got ifindex=%d ip=%v", def.InterfaceIndex, def.BindIP)
	}
}

// A route-only filter pins the egress for its matched domains, but the block
// list its operator configures must still deny traffic. Without this, the panel
// silently stores blocked domains on route filters (for example blocking
// mail.google.com) and the engine ignores them.
func TestRouteOnlyFilterStillEnforcesBlockList(t *testing.T) {
	cfg, err := CompileConfig(EngineConfig{
		AllowPrivateIPs: true,
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "Default Route",
				Mode:           "route",
				Domains:        []string{"google.com"},
				Wildcards:      []string{"*.google.com"},
				BlockDomains:   []string{"mail.google.com", "198.51.100.7"},
				BlockWildcards: []string{"*.blocked.test"},
				OutgoingIP:     "10.8.0.2",
				InterfaceIndex: 12,
			},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan", Networks: []string{"192.168.10.0/24"}, Enabled: true, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := cfg.Accounts[0]

	for _, host := range []string{"mail.google.com", "smtp.mail.google.com", "ads.blocked.test"} {
		if allowed, reason := cfg.CheckHost(acc, host, 443); allowed || reason != "filter_blocked" {
			t.Fatalf("expected %s to be denied by the route filter block list, got allowed=%v reason=%s", host, allowed, reason)
		}
	}

	// Everything else keeps the previous route-only behaviour.
	if allowed, reason := cfg.CheckHost(acc, "www.google.com", 443); !allowed {
		t.Fatalf("expected www.google.com to stay permitted, got reason=%s", reason)
	}
	if allowed, reason := cfg.CheckHost(acc, "unrelated.example.org", 443); !allowed {
		t.Fatalf("expected unrelated host to stay permitted, got reason=%s", reason)
	}
	if r := cfg.SelectRoute(acc, "www.google.com", netip.Addr{}); r.InterfaceIndex != 12 || r.BindIP.String() != "10.8.0.2" {
		t.Fatalf("expected matched host to keep the pinned egress, got ifindex=%d ip=%v", r.InterfaceIndex, r.BindIP)
	}

	// The numeric-address gate denies blocked addresses in route mode too.
	blockedAddr, parseErr := netip.ParseAddr("198.51.100.7")
	if parseErr != nil {
		t.Fatalf("ParseAddr: %v", parseErr)
	}
	if err := cfg.checkDestinationAddress(acc, "host.example", blockedAddr, false); err == nil || !strings.Contains(err.Error(), "filter_blocked") {
		t.Fatalf("expected the blocked address to deny with filter_blocked, got %v", err)
	}
	openAddr, parseErr := netip.ParseAddr("198.51.100.8")
	if parseErr != nil {
		t.Fatalf("ParseAddr: %v", parseErr)
	}
	if err := cfg.checkDestinationAddress(acc, "host.example", openAddr, false); err != nil {
		t.Fatalf("expected unlisted address to be permitted under a route-only filter, got %v", err)
	}
}

func TestLiveHTTPConnectSOCKS5AndReload(t *testing.T) {
	// Start backend HTTP server
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "hello:%s", r.URL.Path)
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	backendHost, backendPortStr, _ := net.SplitHostPort(backendAddr)
	backendPort, _ := strconv.Atoi(backendPortStr)

	// Start raw TCP echo server for CONNECT tunnel test
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	_, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "engine.config.json")
	passHash := makeTestHash("proxy-pass")
	adminToken := "test-admin-secret"

	writeCfg := func(ver int, allowPrivate bool, accounts []AccountConfig) {
		cfgObj := EngineConfig{
			Version:         ver,
			AllowPrivateIPs: allowPrivate,
			Admin:           AdminConfig{Listen: "127.0.0.1:0", Token: adminToken},
			Timeouts:        TimeoutsConfig{DialSeconds: 5, HeaderSeconds: 5, IdleSeconds: 5},
			Limits:          LimitsConfig{MaxConcurrentConnections: 32},
			Lists: map[string][]string{
				"allow": {backendHost},
				"block": {"evil.example.com"},
			},
			GlobalBlockList: []string{"block"},
			WebFilters: []WebFilterConfig{
				{ID: 1, Name: "Allow", Mode: "allow", Lists: []string{"allow"}},
			},
			Accounts: accounts,
		}
		data, _ := json.MarshalIndent(cfgObj, "", "  ")
		if err := os.WriteFile(cfgPath, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	writeCfg(1, true, []AccountConfig{
		{
			ID:           1,
			Username:     "alice",
			PasswordHash: passHash,
			Enabled:      true,
			WebFilterID:  1,
		},
	})

	cfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(cfg, cfgPath)
	defer eng.CloseAll()

	// Start proxy listener on ephemeral port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	eng.addListener(ln)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go eng.ServeConnection(c)
		}
	}()
	proxyAddr := ln.Addr().String()

	// 1. Unauthenticated HTTP request must return 407
	{
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "GET http://%s/noauth HTTP/1.1\r\nHost: %s\r\n\r\n", backendAddr, backendAddr)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil || resp.StatusCode != 407 {
			t.Fatalf("expected 407, got status=%v err=%v", resp, err)
		}
	}

	// 2. Authenticated HTTP forward proxy request succeeds
	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:proxy-pass"))
	{
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "GET http://%s/hello-http HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", backendAddr, backendAddr, authHdr)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		c.Close()
		if resp.StatusCode != 200 || string(body) != "hello:/hello-http" {
			t.Fatalf("unexpected HTTP proxy response: status=%d body=%q", resp.StatusCode, string(body))
		}
	}

	// 3. Blocked domain returns 403
	{
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\nProxy-Authorization: %s\r\n\r\n", authHdr)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil || resp.StatusCode != 403 {
			t.Fatalf("expected 403 for blocked host, got %v err=%v", resp, err)
		}
	}

	// 4. Authenticated CONNECT tunnel to echo server succeeds
	{
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = fmt.Fprintf(c, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nProxy-Authorization: %s\r\n\r\n", echoPortStr, echoPortStr, authHdr)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("expected 200 CONNECT, got %v err=%v", resp, err)
		}
		_, _ = c.Write([]byte("ping-connect"))
		buf := make([]byte, len("ping-connect"))
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping-connect" {
			t.Fatalf("CONNECT echo mismatch: %q err=%v", string(buf), err)
		}
	}

	// 5. SOCKS5 with RFC 1929 username/password auth succeeds
	{
		sc, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		_, _ = sc.Write([]byte{5, 1, 0x02})
		greet := make([]byte, 2)
		if _, err := io.ReadFull(sc, greet); err != nil || greet[0] != 5 || greet[1] != 0x02 {
			t.Fatalf("bad SOCKS5 auth greeting: %v %v", greet, err)
		}
		// Auth subnegotiation: ver=1, ulen, user, plen, pass
		user, pass := "alice", "proxy-pass"
		authMsg := append([]byte{1, byte(len(user))}, []byte(user)...)
		authMsg = append(authMsg, byte(len(pass)))
		authMsg = append(authMsg, []byte(pass)...)
		_, _ = sc.Write(authMsg)
		authRep := make([]byte, 2)
		if _, err := io.ReadFull(sc, authRep); err != nil || authRep[1] != 0 {
			t.Fatalf("bad SOCKS5 auth reply: %v %v", authRep, err)
		}
		connectCmd := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(backendPort >> 8), byte(backendPort & 0xff)}
		_, _ = sc.Write(connectCmd)
		socksReply := make([]byte, 10)
		if _, err := io.ReadFull(sc, socksReply); err != nil || socksReply[1] != 0 {
			t.Fatalf("bad SOCKS5 connect reply: %v %v", socksReply, err)
		}
		_, _ = sc.Write([]byte("GET /socks-ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"))
		resp, err := http.ReadResponse(bufio.NewReader(sc), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "hello:/socks-ok" {
			t.Fatalf("unexpected SOCKS5 response: %d %q", resp.StatusCode, string(body))
		}
	}

	// 6. Admin API auth + hot reload to SSRF-protected mode (AllowPrivateIPs: false)
	adminHandler := newAdminHandler(eng, nil)
	// Unauthorized without token
	rec := httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/status", nil))
	if rec.Code != 401 {
		t.Fatalf("expected 401 without admin token, got %d", rec.Code)
	}
	// Update config on disk to version=2 with AllowPrivateIPs=false
	writeCfg(2, false, []AccountConfig{
		{ID: 1, Username: "alice", PasswordHash: passHash, Enabled: true, WebFilterID: 1},
	})
	reqReload := httptest.NewRequest(http.MethodPost, "/admin/reload", nil)
	reqReload.Header.Set("Authorization", "Bearer "+adminToken)
	recReload := httptest.NewRecorder()
	adminHandler.ServeHTTP(recReload, reqReload)
	if recReload.Code != 200 || eng.Config().Raw.Version != 2 {
		t.Fatalf("reload failed: code=%d body=%s", recReload.Code, recReload.Body.String())
	}
	// Now connecting to 127.0.0.1 must be blocked with 403 (SSRF guard)
	{
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "GET http://%s/blocked-ssrf HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", backendAddr, backendAddr, authHdr)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil || resp.StatusCode != 403 {
			t.Fatalf("expected 403 when AllowPrivateIPs=false, got %v err=%v", resp, err)
		}
	}
}

// --- Additional engine regression coverage ---

func regressionConfig() EngineConfig {
	cfg := DefaultEngineConfig()
	cfg.Version = 1
	cfg.Admin = AdminConfig{Listen: "127.0.0.1:0", Token: "regression-token"}
	cfg.Listeners.HTTP.Enabled = false
	cfg.Listeners.SOCKS.Enabled = false
	cfg.Listeners.HTTP.Listen = "127.0.0.1:0"
	cfg.Listeners.SOCKS.Listen = "127.0.0.1:0"
	cfg.Timeouts = TimeoutsConfig{DialSeconds: 5, HeaderSeconds: 5, IdleSeconds: 5}
	cfg.Limits = LimitsConfig{MaxConcurrentConnections: 32}
	return cfg
}

func writeRegressionConfig(t *testing.T, path string, cfg EngineConfig) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
}

func regressionBool(v bool) *bool { return &v }

func regressionPasswordAccount(id int, username, hash string) AccountConfig {
	return AccountConfig{ID: id, Username: username, PasswordHash: hash, Enabled: true}
}

func startRegressionProxy(t *testing.T, eng *Engine) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !eng.addListener(ln) {
		_ = ln.Close()
		t.Fatal("engine refused listener registration")
	}
	t.Cleanup(eng.CloseAll)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go eng.ServeConnection(conn)
		}
	}()
	return ln.Addr().String()
}

func TestCompileConfigRejectsUnsafeOrAmbiguousPolicies(t *testing.T) {
	hash := makeTestHash("secret")
	tests := []struct {
		name   string
		mutate func(*EngineConfig)
	}{
		{"invalid default outgoing IP", func(c *EngineConfig) { c.DefaultOutgoingIP = "not-an-ip" }},
		{"multicast outgoing IP", func(c *EngineConfig) { c.DefaultOutgoingIP = "224.0.0.1" }},
		{"invalid account outgoing IP", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.OutgoingIP = "192.168.1.999"
			c.Accounts = []AccountConfig{a}
		}},
		{"invalid filter outgoing IP", func(c *EngineConfig) {
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Domains: []string{"example.com"}, OutgoingIP: "bad-bind"}}
		}},
		{"duplicate account IDs", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{regressionPasswordAccount(1, "alice", hash), regressionPasswordAccount(1, "bob", hash)}
		}},
		{"duplicate usernames", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{regressionPasswordAccount(1, "alice", hash), regressionPasswordAccount(2, "alice", hash)}
		}},
		{"duplicate filter IDs", func(c *EngineConfig) {
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Domains: []string{"a.example"}}, {ID: 1, Mode: "block", Domains: []string{"b.example"}}}
		}},
		{"invalid range lower address", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{{ID: 1, Username: "lan", Enabled: true, IPLow: "bad", IPHigh: "192.168.1.2"}}
		}},
		{"mixed family range", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{{ID: 1, Username: "lan", Enabled: true, IPLow: "192.168.1.2", IPHigh: "2001:db8::2"}}
		}},
		{"reversed range", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{{ID: 1, Username: "lan", Enabled: true, IPLow: "192.168.1.3", IPHigh: "192.168.1.2"}}
		}},
		{"invalid range upper address", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{{ID: 1, Username: "lan", Enabled: true, IPLow: "192.168.1.2", IPHigh: "300.1.1.1"}}
		}},
		{"zero allowed port", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.AllowedPorts = []int{80, 0}
			c.Accounts = []AccountConfig{a}
		}},
		{"negative allowed port", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.AllowedPorts = []int{-1}
			c.Accounts = []AccountConfig{a}
		}},
		{"allowed port above 65535", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.AllowedPorts = []int{65536}
			c.Accounts = []AccountConfig{a}
		}},
		{"explicitly empty allowed ports", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.AllowedPorts = []int{}
			c.Accounts = []AccountConfig{a}
		}},
		{"dangling account filter", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.WebFilterID = 99
			c.Accounts = []AccountConfig{a}
		}},
		{"missing filter txt list", func(c *EngineConfig) {
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"missing.txt"}}}
		}},
		{"missing global txt list", func(c *EngineConfig) { c.GlobalBlockList = []string{"missing.txt"} }},
		{"missing named list", func(c *EngineConfig) {
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"not a valid list or host"}}}
		}},
		{"invalid filter mode", func(c *EngineConfig) {
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow-all", Domains: []string{"example.com"}}}
		}},
		{"empty allow filter", func(c *EngineConfig) { c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow"}} }},
		{"empty route filter", func(c *EngineConfig) { c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "route"}} }},
		{"allow filter with empty inline list", func(c *EngineConfig) {
			c.Lists = map[string][]string{"empty.txt": {}}
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"empty.txt"}}}
		}},
		{"malformed restriction CIDR", func(c *EngineConfig) {
			c.Lists = map[string][]string{"bad.txt": {"10.0.0.0/99"}}
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"bad.txt"}}}
		}},
		{"malformed restriction port", func(c *EngineConfig) {
			c.Lists = map[string][]string{"bad.txt": {"example.com:not-a-port"}}
			c.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Lists: []string{"bad.txt"}}}
		}},
		{"passwordless account without source range", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{{ID: 1, Username: "open", Enabled: true}}
		}},
		{"passwordless whole address family", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{{ID: 1, Username: "open", Enabled: true, IPLow: "0.0.0.0", IPHigh: "255.255.255.255"}}
		}},
		{"malformed password hash", func(c *EngineConfig) {
			c.Accounts = []AccountConfig{regressionPasswordAccount(1, "alice", "bogus")}
		}},
		{"empty username", func(c *EngineConfig) { c.Accounts = []AccountConfig{regressionPasswordAccount(1, "", hash)} }},
		{"both protocols disabled", func(c *EngineConfig) {
			a := regressionPasswordAccount(1, "alice", hash)
			a.AllowHTTP = regressionBool(false)
			a.AllowSOCKS = regressionBool(false)
			c.Accounts = []AccountConfig{a}
		}},
		{"invalid listener port", func(c *EngineConfig) { c.Listeners.HTTP.Listen = "127.0.0.1:65536" }},
		{"invalid admin port", func(c *EngineConfig) { c.Admin.Listen = "127.0.0.1:nope" }},
		{"non-loopback admin without token", func(c *EngineConfig) {
			c.Admin.Listen = "0.0.0.0:0"
			c.Admin.Token = ""
		}},
		{"duplicate normalized inline list", func(c *EngineConfig) {
			c.Lists = map[string][]string{"Allow": {"a.example"}, "Allow.txt": {"b.example"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := regressionConfig()
			tt.mutate(&cfg)
			if _, err := CompileConfig(cfg, t.TempDir()); err == nil {
				t.Fatal("expected malformed or unsafe configuration to be rejected")
			}
		})
	}
}

func TestReloadRejectsStaleVersionsAndListenerChanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "engine.config.json")
	cfg := regressionConfig()
	writeRegressionConfig(t, path, cfg)
	compiled, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, path)
	defer eng.CloseAll()
	handler := newAdminHandler(eng, nil)

	writeRegressionConfig(t, path, cfg)
	if err := eng.Reload(); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("expected equal version to be stale, got %v", err)
	}
	older := cfg
	older.Version = 0
	writeRegressionConfig(t, path, older)
	if err := eng.Reload(); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("expected older version to be stale, got %v", err)
	}

	changed := cfg
	changed.Version = 2
	changed.Listeners.HTTP.Listen = "localhost:0"
	writeRegressionConfig(t, path, changed)
	req := httptest.NewRequest(http.MethodPost, "/admin/reload", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 restart_required, got %d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK    bool   `json:"ok"`
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.OK || body.Code != "restart_required" || body.Error == "" {
		t.Fatalf("unexpected restart-required response: %+v", body)
	}
	if eng.Config().Raw.Version != 1 {
		t.Fatal("restart-required config must not be activated")
	}

	changed = cfg
	changed.Version = 2
	changed.Admin.Listen = "localhost:0"
	writeRegressionConfig(t, path, changed)
	if err := eng.Reload(); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("expected admin-address change to require restart, got %v", err)
	}

	// Concurrent reloads of the same new version are serialized: exactly one
	// may activate it and all others must observe a stale version.
	writeRegressionConfig(t, path, cfg)
	latest := cfg
	latest.Version = 2
	latest.AllowPrivateIPs = true
	writeRegressionConfig(t, path, latest)
	const attempts = 8
	results := make(chan error, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- eng.Reload()
		}()
	}
	wg.Wait()
	close(results)
	successes, stale := 0, 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrStaleConfig):
			stale++
		default:
			t.Fatalf("unexpected concurrent reload error: %v", err)
		}
	}
	if successes != 1 || stale != attempts-1 || eng.Config().Raw.Version != 2 {
		t.Fatalf("serialized reload results: successes=%d stale=%d version=%d", successes, stale, eng.Config().Raw.Version)
	}
}

func TestAtomicAdmissionAcrossReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "engine.config.json")
	cfg := regressionConfig()
	cfg.Limits.MaxConcurrentConnections = 2
	writeRegressionConfig(t, path, cfg)
	compiled, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, path)
	defer eng.CloseAll()

	var admitted, peers []net.Conn
	defer func() {
		for _, conn := range admitted {
			eng.releaseConn(conn)
			_ = conn.Close()
		}
		for _, conn := range peers {
			_ = conn.Close()
		}
	}()
	acquire := func(want bool) net.Conn {
		conn, peer := net.Pipe()
		got := eng.acquireConn(conn)
		if got != want {
			_ = conn.Close()
			_ = peer.Close()
			t.Fatalf("acquireConn=%v, want %v (active=%d max=%d)", got, want, eng.activeConns.Load(), eng.Config().MaxConns)
		}
		if !want {
			return nil
		}
		admitted = append(admitted, conn)
		peers = append(peers, peer)
		return conn
	}
	first := acquire(true)
	second := acquire(true)
	acquire(false)
	if eng.activeConns.Load() != 2 || eng.totalConns.Load() != 2 {
		t.Fatalf("unexpected initial counters: active=%d total=%d", eng.activeConns.Load(), eng.totalConns.Load())
	}

	cfg.Limits.MaxConcurrentConnections = 3
	cfg.Version = 2
	writeRegressionConfig(t, path, cfg)
	if err := eng.Reload(); err != nil {
		t.Fatal(err)
	}
	third := acquire(true)

	cfg.Limits.MaxConcurrentConnections = 1
	cfg.Version = 3
	writeRegressionConfig(t, path, cfg)
	if err := eng.Reload(); err != nil {
		t.Fatal(err)
	}
	acquire(false)
	eng.releaseConn(first)
	eng.releaseConn(second)
	if eng.activeConns.Load() != 1 {
		t.Fatalf("expected one active connection after releases, got %d", eng.activeConns.Load())
	}
	acquire(false)
	eng.releaseConn(third)
	if eng.activeConns.Load() != 0 {
		t.Fatalf("expected zero active connections, got %d", eng.activeConns.Load())
	}
	fourth := acquire(true)
	eng.releaseConn(fourth)
	if eng.totalConns.Load() != 4 || eng.activeConns.Load() != 0 {
		t.Fatalf("inaccurate final counters: active=%d total=%d", eng.activeConns.Load(), eng.totalConns.Load())
	}
}

func regressionOpenAccount(port int) AccountConfig {
	return AccountConfig{
		ID:           1,
		Username:     "loopback-lan",
		Enabled:      true,
		IPLow:        "127.0.0.1",
		IPHigh:       "127.0.0.1",
		AllowedPorts: []int{port},
	}
}

func writeAllRegression(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func TestHTTPHeaderBoundsBeforeAuthentication(t *testing.T) {
	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Accounts = []AccountConfig{regressionPasswordAccount(1, "alice", makeTestHash("secret"))}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)

	tests := []struct {
		name    string
		payload string
	}{
		{"request line", "GET http://example.com/" + strings.Repeat("a", maxHTTPRequestLineBytes+1) + "\r\n\r\n"},
		{"header count", "GET http://example.com/ HTTP/1.1\r\n" + strings.Repeat("X-Test: value\r\n", maxHTTPHeaderCount+1) + "\r\n"},
		{"header bytes", "GET http://example.com/ HTTP/1.1\r\nX-Large: " + strings.Repeat("a", maxHTTPHeaderBytes) + "\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			// An oversized request must receive 431, not reach authentication
			// (which would return 407 for this password-only configuration).
			_ = writeAllRegression(conn, []byte(tt.payload))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("expected bounded-header error response: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
				t.Fatalf("expected 431 before authentication, got %d", resp.StatusCode)
			}
		})
	}
}

func TestUpstreamResponseHeaderBounds(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendAddr := backend.Addr().String()
	_, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)
	backendDone := make(chan error, 1)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			backendDone <- err
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				backendDone <- err
				return
			}
			if line == "\r\n" {
				break
			}
		}
		_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\n%sContent-Length: 0\r\n\r\n", strings.Repeat("X-Test: value\r\n", maxHTTPHeaderCount+1))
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
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", backendAddr, backendAddr)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for oversized upstream headers, got %d", resp.StatusCode)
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

func TestLongStreamingBodiesUseIdleDeadlines(t *testing.T) {
	const chunks = 12
	chunk := []byte(strings.Repeat("x", 16*1024))
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, "%d", len(body))
			return
		}
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for i := 0; i < chunks; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			flusher.Flush()
			if i < chunks-1 {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	_, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Timeouts.HeaderSeconds = 1
	cfg.Timeouts.IdleSeconds = 1
	cfg.Accounts = []AccountConfig{regressionOpenAccount(port)}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)

	// The upload continuously exceeds the old fixed one-second header deadline.
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	total := chunks * len(chunk)
	_, _ = fmt.Fprintf(conn, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", backendAddr, backendAddr, total)
	for i := 0; i < chunks; i++ {
		if err := writeAllRegression(conn, chunk); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		if i < chunks-1 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("long upload failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = conn.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != strconv.Itoa(total) {
		t.Fatalf("unexpected upload response: status=%d body=%q err=%v", resp.StatusCode, body, err)
	}

	// The download likewise remains active for longer than IdleSeconds while
	// never exceeding the bounded HTTP header sizes.
	conn, err = net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET http://%s/stream HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", backendAddr, backendAddr)
	resp, err = http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("long download headers failed: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || len(body) != total {
		t.Fatalf("unexpected download response: status=%d bytes=%d err=%v", resp.StatusCode, len(body), err)
	}
}

func TestConnectHalfCloseWaitsForReverseDirection(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendAddr := backend.Addr().String()
	_, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)
	backendDone := make(chan error, 1)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			backendDone <- err
			return
		}
		defer conn.Close()
		request, err := io.ReadAll(conn)
		if err != nil {
			backendDone <- err
			return
		}
		_, err = conn.Write(append([]byte("reply:"), request...))
		backendDone <- err
	}()

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Timeouts.HeaderSeconds = 2
	cfg.Timeouts.IdleSeconds = 2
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
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	// Pipeline tunnel bytes with the CONNECT headers so bytes read ahead by the
	// handshake parser must be preserved when the bidirectional copy starts.
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nafter-half-close", backendAddr, backendAddr)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: status=%v err=%v", resp, err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("reverse direction closed before backend reply: %v", err)
	}
	if string(reply) != "reply:after-half-close" {
		t.Fatalf("unexpected half-close reply: %q", reply)
	}
	select {
	case err := <-backendDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not finish after EOF")
	}
}

func TestDNSAndSSRFPolicyHelpers(t *testing.T) {
	tests := []struct {
		addr   string
		denied bool
	}{
		{"100.64.0.1", true},
		{"100.127.255.255", true},
		{"192.0.0.1", true},
		{"192.0.2.1", true},
		{"198.18.0.1", true},
		{"198.19.255.255", true},
		{"198.51.100.1", true},
		{"203.0.113.1", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		{"64:ff9b::1", true},
		{"64:ff9b:1::1", true},
		{"100::1", true},
		{"2001:db8::1", true},
		{"2002::1", true},
		{"3fff::1", true},
		{"fec0::1", true},
		{"5f00::1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
		{"2001:4860:4860::8888", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			if got := IsPrivateOrReserved(netip.MustParseAddr(tt.addr)); got != tt.denied {
				t.Fatalf("IsPrivateOrReserved(%s)=%v, want %v", tt.addr, got, tt.denied)
			}
		})
	}
	if !IsPrivateOrReserved(netip.Addr{}) {
		t.Fatal("invalid address must be denied")
	}

	cfg := regressionConfig()
	cfg.Lists = map[string][]string{"blocked": {"192.0.2.0/24"}}
	cfg.GlobalBlockList = []string{"blocked"}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	mixed := newDestinationPolicy(compiled, nil, "example.com", false)
	if err := mixed.control("tcp", "100.64.0.1:80", nil); !errors.Is(err, errBlockedDestination) {
		t.Fatalf("expected disallowed answer to be rejected, got %v", err)
	}
	if err := mixed.control("tcp", "8.8.8.8:80", nil); err != nil {
		t.Fatalf("public answer must remain usable alongside a denied answer: %v", err)
	}
	networkErr := errors.New("network unreachable")
	if err := mixed.classifyDialError(networkErr); !errors.Is(err, networkErr) {
		t.Fatalf("mixed-answer network error must not be mislabeled as policy denial: %v", err)
	}
	allDenied := newDestinationPolicy(compiled, nil, "example.com", false)
	if err := allDenied.control("tcp", "192.0.2.1:80", nil); !errors.Is(err, errBlockedDestination) {
		t.Fatalf("expected globally blocked answer to be rejected, got %v", err)
	}
	policyErr := fmt.Errorf("dial tcp: %w", errBlockedDestination)
	if err := allDenied.classifyDialError(policyErr); !errors.Is(err, errBlockedDestination) {
		t.Fatalf("all-denied dial must retain an actual policy sentinel, got %v", err)
	}

	allowPrivate := regressionConfig()
	allowPrivate.AllowPrivateIPs = true
	allowPrivate.Lists = map[string][]string{"blocked": {"192.0.2.0/24"}}
	allowPrivate.GlobalBlockList = []string{"blocked"}
	privateCompiled, err := CompileConfig(allowPrivate, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := privateCompiled.checkDestinationAddress(nil, "example.com", netip.MustParseAddr("100.64.0.1"), false); err != nil {
		t.Fatalf("explicit allowPrivateIPs should permit CGNAT: %v", err)
	}
	if err := privateCompiled.checkDestinationAddress(nil, "example.com", netip.MustParseAddr("192.0.2.1"), false); !errors.Is(err, errBlockedDestination) {
		t.Fatalf("global blocks must still apply when private IPs are allowed: %v", err)
	}

	cidrAllow := regressionConfig()
	cidrAllow.AllowPrivateIPs = true
	cidrAllow.WebFilters = []WebFilterConfig{{ID: 1, Mode: "allow", Domains: []string{"10.0.0.0/8"}}}
	cidrAllow.Accounts = []AccountConfig{{
		ID: 1, Username: "lan", Enabled: true, IPLow: "127.0.0.1", IPHigh: "127.0.0.1", WebFilterID: 1, AllowedPorts: []int{80},
	}}
	cidrCompiled, err := CompileConfig(cidrAllow, "")
	if err != nil {
		t.Fatal(err)
	}
	acc := cidrCompiled.Accounts[0]
	if allowed, _ := cidrCompiled.CheckHost(acc, "example.com", 80); !allowed {
		t.Fatal("address-only allow filter should defer hostname decision until dialing")
	}
	if err := cidrCompiled.checkDestinationAddress(acc, "example.com", netip.MustParseAddr("10.1.2.3"), false); err != nil {
		t.Fatalf("matching resolved CIDR should be allowed: %v", err)
	}
	if err := cidrCompiled.checkDestinationAddress(acc, "example.com", netip.MustParseAddr("8.8.8.8"), false); !errors.Is(err, errBlockedDestination) {
		t.Fatalf("nonmatching resolved CIDR should be denied: %v", err)
	}
}

func TestAuthenticationThrottlingAndDummyVerification(t *testing.T) {
	cfg := regressionConfig()
	cfg.Accounts = []AccountConfig{
		regressionPasswordAccount(1, "alice", makeTestHash("secret")),
		{ID: 2, Username: "lan", Enabled: true, IPLow: "127.0.0.1", IPHigh: "127.0.0.1", AllowedPorts: []int{80}},
	}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPasswordHash(dummyPasswordHash, dummyPassword, nil, "") {
		t.Fatal("dummy hash must be usable for constant-shape password verification")
	}
	unknownIP := netip.MustParseAddr("203.0.113.10")
	if acc, needsAuth, ok := compiled.Authenticate(unknownIP, "nobody", "secret", "http"); ok || !needsAuth || acc != nil {
		t.Fatalf("unknown username should require auth and fail: acc=%v needs=%v ok=%v", acc, needsAuth, ok)
	}

	throttledIP := netip.MustParseAddr("203.0.113.20")
	for i := 0; i < authFailureLimit; i++ {
		if _, needsAuth, ok := compiled.Authenticate(throttledIP, "alice", "wrong", "http"); ok || !needsAuth {
			t.Fatalf("wrong password attempt %d was not rejected", i+1)
		}
	}
	if _, needsAuth, ok := compiled.Authenticate(throttledIP, "alice", "secret", "http"); ok || !needsAuth {
		t.Fatal("correct password must still be rejected while the source IP is throttled")
	}
	otherIP := netip.MustParseAddr("203.0.113.21")
	acc, needsAuth, ok := compiled.Authenticate(otherIP, "alice", "secret", "http")
	if !ok || needsAuth || acc == nil || acc.Username != "alice" {
		t.Fatalf("throttle must be scoped per source IP: acc=%v needs=%v ok=%v", acc, needsAuth, ok)
	}
	acc, needsAuth, ok = compiled.Authenticate(netip.MustParseAddr("127.0.0.1"), "", "", "http")
	if !ok || needsAuth || acc == nil || acc.Username != "lan" {
		t.Fatalf("bounded passwordless LAN account should still work: acc=%v needs=%v ok=%v", acc, needsAuth, ok)
	}
	if _, needsAuth, ok = compiled.Authenticate(netip.MustParseAddr("203.0.113.22"), "", "secret", "http"); ok || !needsAuth {
		t.Fatal("a password with an empty username must not fall through to open-account authentication")
	}
}

func waitRegressionActive(t *testing.T, eng *Engine, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if eng.activeConns.Load() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("active connections=%d, want %d", eng.activeConns.Load(), want)
}

func TestShutdownForceClosesAfterBoundedDrain(t *testing.T) {
	cfg := regressionConfig()
	cfg.Accounts = []AccountConfig{regressionOpenAccount(80)}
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
	waitRegressionActive(t, eng, 1, 2*time.Second)
	started := time.Now()
	if err := eng.Shutdown(50 * time.Millisecond); !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("expected bounded force-close timeout, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("shutdown exceeded its bound: %v", elapsed)
	}
	if fresh, err := net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond); err == nil {
		_ = fresh.Close()
		t.Fatal("shutdown listener still accepts connections")
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("force-closed connection remained usable")
	}
	waitRegressionActive(t, eng, 0, 2*time.Second)
}

func TestShutdownForceClosesStalledUpstream(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendAddr := backend.Addr().String()
	_, portStr, _ := net.SplitHostPort(backendAddr)
	port, _ := strconv.Atoi(portStr)
	requestSeen := make(chan struct{})
	backendClosed := make(chan struct{})
	go func() {
		defer close(backendClosed)
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		close(requestSeen)
		// Never answer. Shutdown must close the tracked upstream socket as well
		// as the client socket to release this stalled response read.
		_, _ = conn.Read(make([]byte, 1))
	}()

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Timeouts.IdleSeconds = 300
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
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", backendAddr, backendAddr)
	select {
	case <-requestSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not reach the stalled upstream")
	}
	if err := eng.Shutdown(50 * time.Millisecond); !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("expected bounded force-close timeout, got %v", err)
	}
	select {
	case <-backendClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not force-close the upstream socket")
	}
	waitRegressionActive(t, eng, 0, 2*time.Second)
}

func openRegressionSocksTunnel(t *testing.T, proxyAddr string, port int) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tcpConn := conn.(*net.TCPConn)
	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeAllRegression(tcpConn, []byte{5, 1, 0}); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(tcpConn, greeting); err != nil || greeting[0] != 5 || greeting[1] != 0 {
		_ = tcpConn.Close()
		t.Fatalf("SOCKS greeting failed: %v %v", greeting, err)
	}
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port & 0xff)}
	if err := writeAllRegression(tcpConn, request); err != nil {
		_ = tcpConn.Close()
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(tcpConn, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
		_ = tcpConn.Close()
		t.Fatalf("SOCKS connect failed: %v %v", reply, err)
	}
	return tcpConn
}

func TestShutdownDrainsActiveTunnelBeforeDeadline(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	_, portStr, _ := net.SplitHostPort(backend.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Accounts = []AccountConfig{regressionOpenAccount(port)}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)
	tunnel := openRegressionSocksTunnel(t, proxyAddr, port)
	defer tunnel.Close()
	if _, err := tunnel.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	before := make([]byte, len("before"))
	if _, err := io.ReadFull(tunnel, before); err != nil || string(before) != "before" {
		t.Fatalf("tunnel failed before shutdown: %q %v", before, err)
	}
	waitRegressionActive(t, eng, 1, 2*time.Second)

	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- eng.Shutdown(2 * time.Second) }()
	deadline := time.Now().Add(time.Second)
	for {
		fresh, err := net.DialTimeout("tcp", proxyAddr, 50*time.Millisecond)
		if err != nil {
			break
		}
		_ = fresh.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener did not stop accepting during shutdown")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := tunnel.Write([]byte("during")); err != nil {
		t.Fatalf("active tunnel was closed before drain completed: %v", err)
	}
	during := make([]byte, len("during"))
	if _, err := io.ReadFull(tunnel, during); err != nil || string(during) != "during" {
		t.Fatalf("active tunnel stopped working during drain: %q %v", during, err)
	}
	_ = tunnel.Close()
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("active tunnel should drain gracefully: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("graceful shutdown did not complete")
	}
	waitRegressionActive(t, eng, 0, time.Second)
}

func TestSocksOnlySharedAddressStartsListener(t *testing.T) {
	cfg := regressionConfig()
	cfg.Listeners.HTTP.Enabled = false
	cfg.Listeners.HTTP.Listen = "127.0.0.1:0"
	cfg.Listeners.SOCKS.Enabled = true
	cfg.Listeners.SOCKS.Listen = cfg.Listeners.HTTP.Listen
	cfg.Accounts = []AccountConfig{regressionOpenAccount(80)}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	t.Cleanup(eng.CloseAll)
	if err := startListeners(eng); err != nil {
		t.Fatal(err)
	}
	eng.lnMu.Lock()
	listeners := append([]net.Listener(nil), eng.listeners...)
	adminAddr := eng.adminSrv.Addr
	eng.lnMu.Unlock()
	if len(listeners) != 2 {
		t.Fatalf("expected one admin and one shared proxy listener, got %d", len(listeners))
	}
	var proxyAddr string
	for _, ln := range listeners {
		if ln.Addr().String() != adminAddr {
			proxyAddr = ln.Addr().String()
		}
	}
	if proxyAddr == "" {
		t.Fatal("SOCKS-only shared address did not produce a proxy listener")
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("shared listener did not accept SOCKS5 no-auth: %v %v", reply, err)
	}
}

func TestAccountCIDRNetworksBlockListsAndPacServing(t *testing.T) {
	dir := t.TempDir()
	sitesDir := dir + "/Sites"
	if err := os.MkdirAll(sitesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pacBody := "function FindProxyForURL(url, host) { return 'PROXY 192.168.10.15:8080; DIRECT'; }\n"
	if err := os.WriteFile(sitesDir+"/proxy.pac", []byte(pacBody), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.ListsDir = sitesDir
	cfg.Lists = map[string][]string{
		"Allow.txt":      {"*.example.com"},
		"ExtraBlock.txt": {"ads.example.com", "blocked.example.com"},
	}
	cfg.WebFilters = []WebFilterConfig{
		{
			ID:         1,
			Name:       "Combined Allow+Block",
			Mode:       "allow",
			Lists:      []string{"Allow.txt"},
			BlockLists: []string{"ExtraBlock.txt"},
		},
		{
			ID:   2,
			Name: "VIP Unfiltered",
			Mode: "block",
		},
	}
	cfg.Accounts = []AccountConfig{
		{
			ID:          1,
			Username:    "Corp Subnet",
			Enabled:     true,
			Networks:    []string{"10.0.0.0/8", "192.168.10.0/255.255.255.0", "127.0.0.0/8"},
			WebFilterID: 1,
		},
		{
			ID:          2,
			Username:    "Specific Loopback VIP",
			Enabled:     true,
			Networks:    []string{"127.0.0.1"},
			WebFilterID: 2,
		},
	}

	compiled, err := CompileConfig(cfg, dir)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}

	// Verify CIDR/mask matching and specificity precedence (127.0.0.1/32 beats 127.0.0.0/8)
	acc, _, ok := compiled.Authenticate(netip.MustParseAddr("127.0.0.1"), "", "", "http")
	if !ok || acc == nil || acc.Username != "Specific Loopback VIP" {
		t.Fatalf("expected /32 rule to beat /8 subnet, got %+v (ok=%v)", acc, ok)
	}
	acc, _, ok = compiled.Authenticate(netip.MustParseAddr("10.42.99.5"), "", "", "http")
	if !ok || acc == nil || acc.Username != "Corp Subnet" {
		t.Fatalf("expected 10.0.0.0/8 match, got %+v (ok=%v)", acc, ok)
	}
	acc, _, ok = compiled.Authenticate(netip.MustParseAddr("192.168.10.88"), "", "", "http")
	if !ok || acc == nil || acc.Username != "Corp Subnet" {
		t.Fatalf("expected subnet-mask 192.168.10.0/24 match, got %+v (ok=%v)", acc, ok)
	}

	// Verify combined Allow + BlockLists behavior and detailed reasons
	if allowed, reason := compiled.CheckHost(acc, "www.example.com", 443); !allowed || reason != "" {
		t.Fatalf("expected www.example.com allowed, got allowed=%v reason=%q", allowed, reason)
	}
	if allowed, reason := compiled.CheckHost(acc, "ads.example.com", 443); allowed || reason != "filter_blocked" {
		t.Fatalf("expected ads.example.com blocked by BlockLists, got allowed=%v reason=%q", allowed, reason)
	}
	if allowed, reason := compiled.CheckHost(acc, "other.org", 443); allowed || reason != "filter_not_allowed" {
		t.Fatalf("expected other.org filter_not_allowed, got allowed=%v reason=%q", allowed, reason)
	}

	// Verify direct GET /proxy.pac and GET / on proxy listener do not pollute blockedRequests/activity
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)

	resp, err := http.Get("http://" + proxyAddr + "/proxy.pac")
	if err != nil {
		t.Fatalf("GET /proxy.pac failed: %v", err)
	}
	gotPac, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotPac) != pacBody {
		t.Fatalf("unexpected /proxy.pac response: status=%d body=%q", resp.StatusCode, gotPac)
	}

	resp2, err := http.Get("http://" + proxyAddr + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 notice on direct listener hit, got %d", resp2.StatusCode)
	}
	if eng.blockedReqs.Load() != 0 || len(eng.activity.Snapshot()) != 0 {
		t.Fatalf("origin-form proxy listener hits must not pollute blockedRequests=%d or activity=%d",
			eng.blockedReqs.Load(), len(eng.activity.Snapshot()))
	}
}

func TestMultiGatewayUpstreamHTTPAndSOCKS5AndMonitorClear(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("backend-ok:" + r.URL.Path))
	}))
	defer backend.Close()
	backendHostPort := strings.TrimPrefix(backend.URL, "http://")

	// Minimal upstream HTTP proxy supporting both forward HTTP and CONNECT
	var httpGwHits atomic.Int64
	httpGatewayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpGatewayLn.Close()
	go func() {
		for {
			c, err := httpGatewayLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Header.Get("Proxy-Authorization") == "" {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				httpGwHits.Add(1)
				if req.Method == http.MethodConnect {
					up, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
					if err != nil {
						_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
						return
					}
					defer up.Close()
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
					go io.Copy(up, br)
					_, _ = io.Copy(conn, up)
					return
				}
				outReq, _ := http.NewRequest(req.Method, req.RequestURI, req.Body)
				resp, err := http.DefaultTransport.RoundTrip(outReq)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				_ = resp.Write(conn)
			}(c)
		}
	}()

	// Minimal upstream SOCKS5 proxy requiring RFC 1929 username/password auth
	var socksGwHits atomic.Int64
	socksGatewayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksGatewayLn.Close()
	go func() {
		for {
			c, err := socksGatewayLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02}) // Require RFC 1929 auth
				authHdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, authHdr); err != nil {
					return
				}
				uname := make([]byte, authHdr[1])
				_, _ = io.ReadFull(conn, uname)
				plen := make([]byte, 1)
				_, _ = io.ReadFull(conn, plen)
				pass := make([]byte, plen[0])
				_, _ = io.ReadFull(conn, pass)
				if string(uname) != "gwuser" || string(pass) != "gwpass" {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})
				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil {
					return
				}
				var target string
				switch reqHdr[3] {
				case 0x01:
					ip := make([]byte, 4)
					_, _ = io.ReadFull(conn, ip)
					pb := make([]byte, 2)
					_, _ = io.ReadFull(conn, pb)
					target = fmt.Sprintf("%s:%d", net.IP(ip).String(), int(pb[0])<<8|int(pb[1]))
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					hb := make([]byte, lb[0])
					_, _ = io.ReadFull(conn, hb)
					pb := make([]byte, 2)
					_, _ = io.ReadFull(conn, pb)
					target = fmt.Sprintf("%s:%d", string(hb), int(pb[0])<<8|int(pb[1]))
				}
				up, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				socksGwHits.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go io.Copy(up, conn)
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Gateways = []GatewayConfig{
		{
			ID:           1,
			Name:         "WAN-HTTP",
			Type:         "http",
			Enabled:      true,
			UpstreamAddr: httpGatewayLn.Addr().String(),
			Username:     "gwuser",
			Password:     "gwpass",
		},
		{
			ID:           2,
			Name:         "WAN-SOCKS5",
			Type:         "socks5",
			Enabled:      true,
			UpstreamAddr: socksGatewayLn.Addr().String(),
			Username:     "gwuser",
			Password:     "gwpass",
		},
	}
	cfg.Accounts = []AccountConfig{
		{
			ID:           1,
			Username:     "http-gw-user",
			PasswordHash: makeTestHash("pass1"),
			Enabled:      true,
			GatewayID:    1,
		},
		{
			ID:           2,
			Username:     "socks-gw-user",
			PasswordHash: makeTestHash("pass2"),
			Enabled:      true,
			GatewayID:    2,
		},
	}

	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)

	// 1. Plain HTTP forward via WAN-HTTP gateway
	proxyURL1, _ := url.Parse("http://http-gw-user:pass1@" + proxyAddr)
	client1 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL1)}, Timeout: 4 * time.Second}
	r1, err := client1.Get(backend.URL + "/via-http")
	if err != nil {
		t.Fatalf("HTTP via WAN-HTTP failed: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if string(b1) != "backend-ok:/via-http" || httpGwHits.Load() == 0 {
		t.Fatalf("expected backend-ok:/via-http through WAN-HTTP, got body=%q hits=%d", b1, httpGwHits.Load())
	}

	// 2. HTTP forward via WAN-SOCKS5 gateway (engine dials backend over upstream SOCKS5!)
	proxyURL2, _ := url.Parse("http://socks-gw-user:pass2@" + proxyAddr)
	client2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL2)}, Timeout: 4 * time.Second}
	r2, err := client2.Get("http://" + backendHostPort + "/via-socks")
	if err != nil {
		t.Fatalf("HTTP via WAN-SOCKS5 failed: %v", err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if string(b2) != "backend-ok:/via-socks" || socksGwHits.Load() == 0 {
		t.Fatalf("expected backend-ok:/via-socks through WAN-SOCKS5, got body=%q hits=%d", b2, socksGwHits.Load())
	}

	snap := eng.activity.Snapshot()
	if len(snap) < 2 {
		t.Fatalf("expected at least 2 activity entries, got %d", len(snap))
	}
	if !strings.HasPrefix(snap[0].Gateway, "WAN-SOCKS5") || snap[0].Reason != "allowed" || snap[0].Status != 200 {
		t.Fatalf("expected rich activity metadata for WAN-SOCKS5, got %+v", snap[0])
	}
	eng.ClearActivity()
	if len(eng.activity.Snapshot()) != 0 {
		t.Fatalf("expected ClearActivity to remove finished entries, got %d", len(eng.activity.Snapshot()))
	}
}

func TestCacheDomainDynamicLease(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:             1,
				Name:           "Speedtest with CDNs",
				Mode:           "allow",
				Domains:        []string{"speedtest.net"},
				Wildcards:      []string{"*.speedtest.net"},
				CacheDomains:   []string{"cdnst.net"},
				CacheWildcards: []string{"*.cdnst.net", "*.ziffstatic.com"},
				CacheTTL:       2, // 2-second lease for testing
			},
		},
		Accounts: []AccountConfig{
			{
				ID:          1,
				Username:    "lan-user",
				Enabled:     true,
				Networks:    []string{"192.168.10.0/24"},
				WebFilterID: 1,
			},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]
	lm := newLeaseManager()

	client1 := "192.168.10.50"
	client2 := "192.168.10.51"

	// 1. Direct access to cache domain before visiting primary site -> MUST BE BLOCKED
	allowed, reason := compiled.CheckHostClient(acc, "r.cdnst.net", 443, client1, lm)
	if allowed || reason != "cache_no_lease" {
		t.Fatalf("expected r.cdnst.net to be blocked before lease, got allowed=%v reason=%s", allowed, reason)
	}

	// 2. Client 1 visits primary domain speedtest.net -> ALLOWED and grants lease
	allowed, reason = compiled.CheckHostClient(acc, "speedtest.net", 443, client1, lm)
	if !allowed || reason != "" {
		t.Fatalf("expected speedtest.net to be allowed, got allowed=%v reason=%s", allowed, reason)
	}

	// 3. Client 1 now requests cache asset r.cdnst.net -> ALLOWED via active lease!
	allowed, reason = compiled.CheckHostClient(acc, "r.cdnst.net", 443, client1, lm)
	if !allowed || reason != "cache_lease" {
		t.Fatalf("expected r.cdnst.net to be allowed under active lease, got allowed=%v reason=%s", allowed, reason)
	}

	// 4. Client 2 (who did not visit speedtest.net) requests r.cdnst.net -> BLOCKED (isolated per client IP)
	allowed, reason = compiled.CheckHostClient(acc, "r.cdnst.net", 443, client2, lm)
	if allowed || reason != "cache_no_lease" {
		t.Fatalf("expected client2 to be blocked from r.cdnst.net, got allowed=%v reason=%s", allowed, reason)
	}

	// 5. Wait for lease to expire (2.1 seconds)
	time.Sleep(2100 * time.Millisecond)

	// 6. Client 1 requests r.cdnst.net after timer expired -> BLOCKED again
	allowed, reason = compiled.CheckHostClient(acc, "r.cdnst.net", 443, client1, lm)
	if allowed || reason != "cache_no_lease" {
		t.Fatalf("expected r.cdnst.net to be blocked after TTL expiration, got allowed=%v reason=%s", allowed, reason)
	}
}

func TestAutoLeaseDynamic(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:        1,
				Name:      "FileCR with AutoLease",
				Mode:      "allow",
				Domains:   []string{"filecr.com"},
				Wildcards: []string{"*.filecr.com"},
				AutoLease: true,
				CacheTTL:  2,
				// Cache rules pre-declare a zone (usable before any primary visit);
				// auto-learn also covers hosts discovered during the burst.
				CacheWildcards: []string{"*.imgcdn.org"},
				BlockDomains:   []string{"badtracker.com", "93.184.216.34"},
			},
		},
		Accounts: []AccountConfig{
			{
				ID:          1,
				Username:    "lan-user",
				Enabled:     true,
				Networks:    []string{"192.168.10.0/24"},
				WebFilterID: 1,
			},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]
	lm := newLeaseManager()
	client1 := "192.168.10.60"
	client2 := "192.168.10.61"

	// 1. Direct access to a declared CDN host before visiting the primary site ->
	// BLOCKED. imgcdn.org is inside the filter's own cache wildcards, so the
	// denial names the missing lease rather than the whitelist.
	allowed, reason := compiled.CheckHostClient(acc, "media.imgcdn.org", 443, client1, lm)
	if allowed || reason != "cache_no_lease" {
		t.Fatalf("expected media.imgcdn.org to be blocked before lease, got allowed=%v reason=%s", allowed, reason)
	}

	// 2. Client visits primary site filecr.com -> ALLOWED and grants lease
	allowed, reason = compiled.CheckHostClient(acc, "filecr.com", 443, client1, lm)
	if !allowed || reason != "" {
		t.Fatalf("expected filecr.com to be allowed, got allowed=%v reason=%s", allowed, reason)
	}

	// 3. Client requests background asset media.imgcdn.org under active lease -> ALLOWED via cache_lease
	allowed, reason = compiled.CheckHostClient(acc, "media.imgcdn.org", 443, client1, lm)
	if !allowed || reason != "cache_lease" {
		t.Fatalf("expected media.imgcdn.org to be allowed under active lease, got allowed=%v reason=%s", allowed, reason)
	}

	// 3b. A host the operator never declared stays blocked even during the
	// burst: discovery may only widen policy inside declared zones and the
	// primary's own base domain, so a link clicked during a burst cannot open an
	// unrelated site for the session.
	allowed, reason = compiled.CheckHostClient(acc, "static.unlisted-cdn.net", 443, client1, lm)
	if allowed || reason != "filter_not_allowed" {
		t.Fatalf("expected an undeclared CDN to stay blocked during the burst, got allowed=%v reason=%s", allowed, reason)
	}

	// 3b-ii. The numeric-address guard runs again after DNS, immediately before
	// connect. A host the lease just admitted must not be re-denied there: that
	// second check is why Google Images thumbnails passed the filter and then
	// still failed to load.
	leasedAddr := netip.MustParseAddr("142.250.72.14")
	if err := compiled.checkDestinationAddress(acc, "media.imgcdn.org", leasedAddr, true); err != nil {
		t.Fatalf("expected a leased host to pass the address guard, got %v", err)
	}
	if err := compiled.checkDestinationAddress(acc, "static.unlisted-cdn.net", leasedAddr, false); !errors.Is(err, errBlockedDestination) {
		t.Fatalf("expected an unleased host to be denied at the address guard, got %v", err)
	}
	// The block side stays unconditional: a leased name may not resolve to a
	// blocked address.
	if err := compiled.checkDestinationAddress(acc, "media.imgcdn.org", netip.MustParseAddr("93.184.216.34"), true); !errors.Is(err, errFilterBlockedAddr) {
		t.Fatalf("expected a blocked address to deny even under a lease, got %v", err)
	}

	// 3c. Even with a burst open for another client, an undeclared host stays
	// blocked: the burst no longer leases outside declared zones.
	allowed, reason = compiled.CheckHostClient(acc, "static.unlisted-cdn.net", 443, "192.168.10.62", lm)
	if allowed || reason != "filter_not_allowed" {
		t.Fatalf("expected an undeclared CDN without a burst to be blocked, got allowed=%v reason=%s", allowed, reason)
	}

	// 4. Always-blocked exception badtracker.com -> STILL BLOCKED even under active lease
	allowed, reason = compiled.CheckHostClient(acc, "badtracker.com", 443, client1, lm)
	if allowed || reason != "filter_blocked" {
		t.Fatalf("expected badtracker.com to be blocked even with active lease, got allowed=%v reason=%s", allowed, reason)
	}

	// 5. Client 2 has no lease -> BLOCKED
	allowed, reason = compiled.CheckHostClient(acc, "media.imgcdn.org", 443, client2, lm)
	if allowed || reason != "cache_no_lease" {
		t.Fatalf("expected client2 to be blocked, got allowed=%v reason=%s", allowed, reason)
	}

	// 6. After lease expiration -> BLOCKED
	time.Sleep(2100 * time.Millisecond)
	allowed, reason = compiled.CheckHostClient(acc, "media.imgcdn.org", 443, client1, lm)
	if allowed || reason != "cache_no_lease" {
		t.Fatalf("expected media.imgcdn.org to be blocked after TTL expiry, got allowed=%v reason=%s", allowed, reason)
	}
}

func TestBurstStaysInsidePrimaryBaseDomain(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				// One exact primary, no wildcards: sibling subdomains of the
				// page's own zone are learned during the burst, unrelated zones
				// are not.
				ID: 1, Name: "Exact Primary", Mode: "allow",
				Domains:         []string{"www.google.com"},
				AutoLease:       true,
				CacheBurstTTL:   30,
				CacheSessionTTL: 60,
			},
		},
		Accounts: []AccountConfig{
			{ID: 1, Username: "lan-user", Enabled: true, Networks: []string{"192.168.10.0/24"}, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]
	lm := newLeaseManager()
	client := "192.168.10.84"

	if ok, _ := compiled.CheckHostClient(acc, "www.google.com", 443, client, lm); !ok {
		t.Fatal("expected primary www.google.com to be allowed")
	}
	// A sibling subdomain of the primary's zone is learned during the burst.
	if ok, reason := compiled.CheckHostClient(acc, "accounts.google.com", 443, client, lm); !ok || reason != "cache_lease" {
		t.Fatalf("expected accounts.google.com to be leased in the primary zone, got ok=%v reason=%s", ok, reason)
	}
	// An unrelated site clicked during the same burst stays blocked.
	if ok, reason := compiled.CheckHostClient(acc, "en.wikipedia.org", 443, client, lm); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected en.wikipedia.org to stay blocked during the burst, got ok=%v reason=%s", ok, reason)
	}
}

func TestSmartBurstAndLearnedSessionLease(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:              1,
				Name:            "Smart Burst + Sliding Session",
				Mode:            "allow",
				Domains:         []string{"filecr.com"},
				Wildcards:       []string{"*.filecr.com"},
				CacheBurstTTL:   1,  // 1s discovery burst
				CacheSessionTTL: 10, // 10s learned dependent session
				AutoLease:       true,
				// The only dependent zone the operator declared. Auto-learn can widen
				// policy inside this zone, never outside it.
				CacheWildcards: []string{"*.imgcdn.org"},
				BlockDomains:   []string{"blocked.imgcdn.org"},
			},
		},
		Accounts: []AccountConfig{
			{
				ID:          1,
				Username:    "lan-user",
				Enabled:     true,
				Networks:    []string{"192.168.10.0/24"},
				WebFilterID: 1,
			},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	acc := compiled.Accounts[0]
	lm := newLeaseManager()
	client := "192.168.10.70"

	// 1. Primary visit opens 1s burst + 10s session
	if ok, _ := compiled.CheckHostClient(acc, "filecr.com", 443, client, lm); !ok {
		t.Fatal("expected primary filecr.com to be allowed")
	}

	// 2. During the 1s burst, the page loads a CDN inside the declared zone ->
	// leased. A host the operator never declared stays blocked: the burst may
	// not widen policy outside declared zones and the primary's base domain.
	if ok, reason := compiled.CheckHostClient(acc, "cdn1.imgcdn.org", 443, client, lm); !ok || reason != "cache_lease" {
		t.Fatalf("expected cdn1.imgcdn.org allowed during burst, got ok=%v reason=%s", ok, reason)
	}
	if ok, reason := compiled.CheckHostClient(acc, "d111.cloudfront.net", 443, client, lm); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected undeclared d111.cloudfront.net to stay blocked during burst, got ok=%v reason=%s", ok, reason)
	}

	// 3. Wait 1.2s so the 1s discovery burst window closes, while 10s session remains active
	time.Sleep(1200 * time.Millisecond)

	// 4. Unrelated site typed after burst window closed -> MUST BE BLOCKED
	if ok, reason := compiled.CheckHostClient(acc, "youtube.com", 443, client, lm); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected unrelated youtube.com to be blocked after burst, got ok=%v reason=%s", ok, reason)
	}

	// 5. Multi-tenant hosts outside declared zones stay blocked: never leased
	// during the burst, so nothing carries into the session either.
	if ok, reason := compiled.CheckHostClient(acc, "d111.cloudfront.net", 443, client, lm); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected undeclared d111.cloudfront.net to stay blocked after burst, got ok=%v reason=%s", ok, reason)
	}
	if ok, reason := compiled.CheckHostClient(acc, "d999.cloudfront.net", 443, client, lm); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected unlearned multi-tenant d999.cloudfront.net to stay blocked, got ok=%v reason=%s", ok, reason)
	}

	// 6. Lazy-load scroll after >1s: both cdn1.imgcdn.org and sibling shard cdn2.imgcdn.org stay ALLOWED!
	if ok, reason := compiled.CheckHostClient(acc, "cdn1.imgcdn.org", 443, client, lm); !ok || reason != "cache_lease" {
		t.Fatalf("expected learned cdn1.imgcdn.org to stay allowed after burst, got ok=%v reason=%s", ok, reason)
	}
	if ok, reason := compiled.CheckHostClient(acc, "cdn2.imgcdn.org", 443, client, lm); !ok || reason != "cache_lease" {
		t.Fatalf("expected sibling CDN shard cdn2.imgcdn.org to be allowed in session, got ok=%v reason=%s", ok, reason)
	}

	// 7. Always-blocked subdomain of learned zone still blocked
	if ok, reason := compiled.CheckHostClient(acc, "blocked.imgcdn.org", 443, client, lm); ok || reason != "filter_blocked" {
		t.Fatalf("expected blocked.imgcdn.org to remain blocked, got ok=%v reason=%s", ok, reason)
	}
}

func TestDependentLeasesAreAccountScopedAndExpireWithOpenPrimary(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{{
			ID: 1, Name: "Scoped CDN", Mode: "allow", Domains: []string{"primary.example"},
			CacheWildcards: []string{"*.cdn.example"}, AutoLease: true,
		}},
		Accounts: []AccountConfig{
			{ID: 1, Username: "one", Enabled: true, Networks: []string{"192.168.10.0/24"}, WebFilterID: 1},
			{ID: 2, Username: "two", Enabled: true, Networks: []string{"192.168.10.0/24"}, WebFilterID: 1},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	lm := newLeaseManager()
	clientIP := "192.168.10.44"
	one, two := compiled.Accounts[0], compiled.Accounts[1]
	if ok, _ := compiled.CheckHostClient(one, "primary.example", 443, clientIP, lm); !ok {
		t.Fatal("expected account one primary domain to be allowed")
	}
	if ok, reason := compiled.CheckHostClient(one, "asset.cdn.example", 443, clientIP, lm); !ok || reason != "cache_lease" {
		t.Fatalf("expected account one's dependent host to be leased, got ok=%v reason=%s", ok, reason)
	}
	if ok, reason := compiled.CheckHostClient(two, "asset.cdn.example", 443, clientIP, lm); ok || reason != "cache_no_lease" {
		t.Fatalf("account two must not inherit account one's lease, got ok=%v reason=%s", ok, reason)
	}

	key := leaseClientKey(clientIP, one)
	lm.BeginPrimaryConn(key, 1)
	lm.mu.Lock()
	st := lm.leases[key][1]
	st.sessionExpires = time.Now().Add(-time.Second)
	st.burstExpires = time.Now().Add(-time.Second)
	for host := range st.learnedHosts {
		st.learnedHosts[host] = time.Now().Add(-time.Second)
	}
	lm.mu.Unlock()
	if lm.CheckOrLearnDependent(key, 1, "fresh.cdn.example", 10*time.Second, true) {
		t.Fatal("an open primary tunnel must not bypass expired leases or reopen discovery")
	}
	if lm.HasSessionLease(key, 1, 10*time.Second) {
		t.Fatal("an open primary tunnel must not keep an expired session authorized")
	}
	lm.EndPrimaryConn(key, 1)
}

func TestHTTP2TunnelActivityRenewsBurstLease(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		WebFilters: []WebFilterConfig{
			{
				ID:              1,
				Name:            "H2 Tunnel Renewal",
				Mode:            "allow",
				Wildcards:       []string{"*.filecr.com"},
				CacheBurstTTL:   1,
				CacheSessionTTL: 10,
				AutoLease:       true,
				// The dependent zone this test exercises must be declared for
				// auto-learn to apply inside it at all.
				CacheWildcards: []string{"*.example.net"},
			},
		},
		Accounts: []AccountConfig{
			{
				ID:          1,
				Username:    "lan-user",
				Enabled:     true,
				Networks:    []string{"192.168.10.0/24"},
				WebFilterID: 1,
			},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	eng := NewEngine(compiled, "")
	defer eng.shutdownCancel()

	acc := compiled.Accounts[0]
	clientIP := "192.168.10.80"

	// Initial CONNECT grants 1s burst
	if ok, _ := compiled.CheckHostClient(acc, "www.filecr.com", 443, clientIP, eng.leases); !ok {
		t.Fatal("expected www.filecr.com allowed")
	}

	clientSide, proxyClientSide := net.Pipe()
	upstreamSide, proxyUpstreamSide := net.Pipe()
	defer clientSide.Close()
	defer upstreamSide.Close()

	cleanup, onClientReq := eng.bindPrimaryTunnelHooks(compiled, acc, "www.filecr.com", clientIP)
	donePipe := make(chan struct{})
	go func() {
		defer close(donePipe)
		defer cleanup()
		eng.pipeConns(proxyClientSide, proxyUpstreamSide, 5*time.Second, nil, onClientReq)
	}()

	// Drain upstream reads so writes don't block
	go func() {
		_, _ = io.Copy(io.Discard, upstreamSide)
	}()

	// Wait 1.2s for initial 1s burst to expire
	time.Sleep(1200 * time.Millisecond)

	// Tiny 30-byte H2 PING frame must NOT reopen burst window. This is checked on
	// the lease store directly: once a dependent zone is declared, the policy
	// lookup would admit the host from the live session regardless of the burst.
	_, _ = clientSide.Write(make([]byte, 30))
	time.Sleep(50 * time.Millisecond)
	if eng.leases.CheckOrLearnDependent(leaseClientKey(clientIP, acc), 1, "new-cdn.example.net", 10*time.Second, true) {
		t.Fatal("expected tiny PING frame not to reopen discovery burst")
	}

	// Real 80-byte H2 request over reused tunnel MUST reopen burst window, and the
	// learned host is then admitted because it sits inside the declared zone.
	_, _ = clientSide.Write(make([]byte, 80))
	time.Sleep(50 * time.Millisecond)
	if !eng.leases.CheckOrLearnDependent(leaseClientKey(clientIP, acc), 1, "new-cdn.example.net", 10*time.Second, true) {
		t.Fatal("expected a real H2 request to reopen the discovery burst and learn the dependent host")
	}
	if ok, reason := compiled.CheckHostClient(acc, "new-cdn.example.net", 443, clientIP, eng.leases); !ok || reason != "cache_lease" {
		t.Fatalf("expected H2 tunnel request to reopen burst and allow new-cdn.example.net, got ok=%v reason=%s", ok, reason)
	}

	// A host outside every declared zone and outside the primary's base domain
	// is not learned even while the burst is open: the burst may only widen
	// policy inside declared zones and the primary's own zone.
	if ok, reason := compiled.CheckHostClient(acc, "elsewhere.othercdn.net", 443, clientIP, eng.leases); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected the burst not to learn elsewhere.othercdn.net, got ok=%v reason=%s", ok, reason)
	}
	time.Sleep(1200 * time.Millisecond)
	if ok, reason := compiled.CheckHostClient(acc, "never-requested.example.org", 443, clientIP, eng.leases); ok || reason != "filter_not_allowed" {
		t.Fatalf("expected a host outside any burst to stay blocked, got ok=%v reason=%s", ok, reason)
	}

	_ = clientSide.Close()
	_ = upstreamSide.Close()
	<-donePipe
}

func TestCheckHostFilteredNamesTheDecidingFilter(t *testing.T) {
	compiled, err := CompileConfig(EngineConfig{
		Lists:           map[string][]string{"Block.txt": {"tracker.example"}},
		GlobalBlockList: []string{"Block.txt"},
		WebFilters: []WebFilterConfig{
			{
				ID: 1, Name: "Allow", Mode: "allow",
				Wildcards:       []string{"*.google.com"},
				BlockWildcards:  []string{"mail.google.com"},
				AutoLease:       true,
				CacheBurstTTL:   30,
				CacheSessionTTL: 60,
				// The asset zone this test's page depends on is declared, so the
				// burst leases hosts inside it.
				CacheWildcards: []string{"*.gstatic.com"},
			},
			{ID: 3, Name: "USA", Mode: "allow", Wildcards: []string{"*.cwtv.com"}},
		},
		Accounts: []AccountConfig{
			{
				ID: 1, Username: "lan", Enabled: true,
				Networks: []string{"192.168.10.0/24"}, WebFilterIDs: []int{1, 3},
				AllowedPorts: []int{80, 443},
			},
			{ID: 2, Username: "solo", Enabled: true, Networks: []string{"192.168.20.0/24"}, WebFilterID: 3},
		},
	}, "")
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	lan, solo := compiled.Accounts[0], compiled.Accounts[1]
	lm := newLeaseManager()
	client := "192.168.10.90"

	// The whitelist match names the one filter that allowed the request, not
	// every filter linked to the account ("Allow, USA" was the old chip).
	if ok, reason, by := compiled.CheckHostFiltered(lan, "www.google.com", 443, client, lm); !ok || reason != "" || by != "Allow" {
		t.Fatalf("primary match: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	// A dependent host leased during the burst is attributed to the filter that
	// issued the lease (Google Images serves thumbnails from *.gstatic.com).
	if ok, reason, by := compiled.CheckHostFiltered(lan, "encrypted-tbn0.gstatic.com", 443, client, lm); !ok || reason != "cache_lease" || by != "Allow" {
		t.Fatalf("leased dependent: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	if ok, reason, by := compiled.CheckHostFiltered(lan, "www.cwtv.com", 443, client, lm); !ok || reason != "" || by != "USA" {
		t.Fatalf("second filter match: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	// A block rule keeps its owning filter even though the account also had to
	// satisfy the whitelist.
	if ok, reason, by := compiled.CheckHostFiltered(lan, "mail.google.com", 443, client, lm); ok || reason != "filter_blocked" || by != "Allow" {
		t.Fatalf("block rule: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	// Global block list and port rules have no owning web filter.
	if ok, reason, by := compiled.CheckHostFiltered(lan, "tracker.example", 443, client, lm); ok || reason != "global_block" || by != "" {
		t.Fatalf("global block: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	if ok, reason, by := compiled.CheckHostFiltered(lan, "www.google.com", 22, client, lm); ok || reason != "port_blocked" || by != "" {
		t.Fatalf("port rule: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	// An allow-list miss shared by two filters is not blamed on either one, but a
	// sole allow filter owns the denial.
	if ok, reason, by := compiled.CheckHostFiltered(lan, "other.example.org", 443, "192.168.10.91", lm); ok || reason != "filter_not_allowed" || by != "" {
		t.Fatalf("shared miss: got ok=%v reason=%q by=%q", ok, reason, by)
	}
	if ok, reason, by := compiled.CheckHostFiltered(solo, "other.example.org", 443, "192.168.20.5", lm); ok || reason != "filter_not_allowed" || by != "USA" {
		t.Fatalf("sole allow filter miss: got ok=%v reason=%q by=%q", ok, reason, by)
	}
}
