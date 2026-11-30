package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestEndToEndProxyPipeline exercises the real request path — plain HTTP proxy
// requests, HTTPS CONNECT tunnels, and SOCKS5 on the same auto-detecting
// listener — against a live origin, then verifies the admin health and metrics
// endpoints report exactly what happened. This is the integration gate most
// unit tests mock around.
func TestEndToEndProxyPipelineAndAdminEndpoints(t *testing.T) {
	const originBody = "hello-origin"
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, originBody)
	})
	var originSrv net.Listener
	var err error
	originSrv, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("loopback listeners unavailable")
	}
	server := &http.Server{Handler: origin, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(originSrv) }()
	defer server.Close()
	originHost, originPortStr, _ := net.SplitHostPort(originSrv.Addr().String())
	originURL := "http://" + originSrv.Addr().String() + "/"

	cfg := regressionConfig()
	cfg.AllowPrivateIPs = true
	cfg.Accounts = []AccountConfig{regressionOpenAccount(mustInt(originPortStr))}
	compiled, err := CompileConfig(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(compiled, "")
	proxyAddr := startRegressionProxy(t, eng)

	// --- 1. plain HTTP through the forward proxy
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 8 * time.Second}
	resp, err := client.Get(originURL)
	if err != nil {
		t.Fatalf("proxied HTTP GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != originBody {
		t.Fatalf("proxied HTTP body = %q, want %q", body, originBody)
	}

	// --- 2. CONNECT tunnel for "HTTPS"
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", originHost, originPortStr, originHost, originPortStr); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT status = %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originSrv.Addr().String()); err != nil {
		t.Fatal(err)
	}
	tunneled, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if !strings.Contains(string(tunneled), originBody) {
		t.Fatalf("tunnel did not carry origin bytes: %q", tunneled)
	}

	// --- 3. SOCKS5 on the same listener
	socks, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	_ = socks.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := socks.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	sbr := bufio.NewReader(socks)
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sbr, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greeting = %v err=%v", greet, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(originHost).To4()...)
	req = append(req, byte(mustInt(originPortStr)>>8), byte(mustInt(originPortStr)&0xff))
	if _, err := socks.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(sbr, reply); err != nil || reply[1] != 0x00 {
		t.Fatalf("socks5 reply = %v err=%v", reply, err)
	}
	switch reply[3] {
	case 0x01:
		_, _ = io.ReadFull(sbr, make([]byte, 6))
	case 0x03:
		domainLen := int(reply[4])
		_, _ = io.ReadFull(sbr, make([]byte, domainLen+2))
	case 0x04:
		_, _ = io.ReadFull(sbr, make([]byte, 18))
	}
	if _, err := fmt.Fprintf(socks, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originSrv.Addr().String()); err != nil {
		t.Fatal(err)
	}
	socksBody, err := io.ReadAll(socks)
	if err != nil || !strings.Contains(string(socksBody), originBody) {
		t.Fatalf("socks5 tunnel did not carry origin bytes: %q err=%v", socksBody, err)
	}

	// --- 4. authenticated admin health + metrics reflect the traffic
	adminLn, err := startAdminServer(eng, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adminLn.Close() }()
	adminBase := "http://" + adminLn.Addr().String()

	health := adminGetJSON(t, adminBase+"/admin/health")
	if health["ok"] != true || health["state"] != "running" {
		t.Fatalf("health payload wrong: %v", health)
	}
	if health["version"] != EngineVersion {
		t.Fatalf("health version = %v, want %v", health["version"], EngineVersion)
	}
	listeners, _ := health["listeners"].([]interface{})
	found := false
	for _, l := range listeners {
		if s, _ := l.(string); s == proxyAddr {
			found = true
		}
	}
	if !found {
		t.Fatalf("health listeners must include the proxy listener %v: %v", proxyAddr, listeners)
	}
	if ago, _ := health["lastAcceptSecondsAgo"].(float64); ago < 0 {
		t.Fatalf("lastAcceptSecondsAgo must be set after served traffic, got %v", health["lastAcceptSecondsAgo"])
	}

	metrics := adminGetJSON(t, adminBase+"/admin/metrics")
	for _, key := range []string{"authFailures", "dialFailures", "poolFailovers", "connRejections", "httpRequests", "connectRequests", "socksRequests"} {
		if _, ok := metrics[key]; !ok {
			t.Fatalf("metrics missing %s", key)
		}
	}
	if v, _ := metrics["httpRequests"].(float64); v < 1 {
		t.Fatalf("httpRequests=%v, want >=1", metrics["httpRequests"])
	}
	if v, _ := metrics["connectRequests"].(float64); v < 1 {
		t.Fatalf("connectRequests=%v, want >=1", metrics["connectRequests"])
	}
	if v, _ := metrics["socksRequests"].(float64); v < 1 {
		t.Fatalf("socksRequests=%v, want >=1", metrics["socksRequests"])
	}
	if v, _ := metrics["totalConnections"].(float64); v < 3 {
		t.Fatalf("totalConnections=%v, want >=3", metrics["totalConnections"])
	}
	// Unauthorized access must not leak anything.
	badReq, _ := http.NewRequest("GET", adminBase+"/admin/health", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token status=%d, want 401", badResp.StatusCode)
	}
}

func adminGetJSON(t *testing.T, rawURL string) map[string]interface{} {
	t.Helper()
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer regression-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s status=%d", rawURL, resp.StatusCode)
	}
	var out map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func mustInt(s string) int {
	n := 0
	for _, ch := range s {
		n = n*10 + int(ch-'0')
	}
	return n
}

// TestInterfaceNameBindingFailsClosed: a route pinned to a named adapter that
// is absent must fail with an actionable error rather than leaking through a
// default route.
func TestInterfaceNameBindingFailsClosed(t *testing.T) {
	cfg := &CompiledConfig{DialTimeout: 2 * time.Second, AllowPrivateIPs: true}
	route := OutgoingRoute{InterfaceName: "definitely-not-a-real-adapter-xyz"}
	if !route.Pinned() {
		t.Fatal("a named binding must count as pinned")
	}
	candidate := upstreamCandidate{
		addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1},
		route:  route,
		policy: newDestinationPolicy(cfg, nil, "missing.example", false),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, err := dialUpstreamCandidate(ctx, cfg, candidate)
	if err == nil || !strings.Contains(err.Error(), "definitely-not-a-real-adapter-xyz") {
		t.Fatalf("missing named adapter must fail closed with the adapter name, got %v", err)
	}
}
