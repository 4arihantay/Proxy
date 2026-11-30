package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxHTTPRequestLineBytes   = 8 * 1024
	maxHTTPHeaderBytes        = 64 * 1024
	maxHTTPHeaderCount        = 100
	maxInformationalResponses = 16
	defaultShutdownTimeout    = 5 * time.Second
)

var (
	errHTTPHeaderTooLarge = errors.New("HTTP headers exceed configured bounds")
	errEngineShuttingDown = errors.New("engine is shutting down")
	// ErrShutdownTimeout means active proxy connections did not drain before
	// the graceful deadline and were force-closed.
	ErrShutdownTimeout = errors.New("proxy connections did not drain before shutdown timeout")
)

type Engine struct {
	cfgPath string
	mu      atomic.Pointer[CompiledConfig]

	// Reload is serialized independently from request handling. Config swaps
	// also take connMu so admission always observes a stable current maximum.
	reloadMu sync.Mutex
	connMu   sync.Mutex
	connWG   sync.WaitGroup
	conns    map[net.Conn]struct{}

	totalConns  atomic.Int64
	activeConns atomic.Int64
	blockedReqs atomic.Int64
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64

	// Operational counters surfaced through /admin/health and /admin/metrics so
	// the panel watchdog can tell "alive" from "working" and the dashboard can
	// show why traffic fails.
	authFailures    atomic.Int64
	dialFailures    atomic.Int64
	poolFailovers   atomic.Int64
	connRejections  atomic.Int64
	httpRequests    atomic.Int64
	connectRequests atomic.Int64
	socksRequests   atomic.Int64
	lastAcceptAt    atomic.Int64
	lastReloadAt    atomic.Int64
	lastReloadError atomic.Pointer[string]

	startTime time.Time
	activity  *activityLog
	dns       *dnsCache

	shuttingDown   atomic.Bool
	shutdownOnce   sync.Once
	shutdownDone   chan struct{}
	shutdownErr    error
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	authLimiter    *authLimiter

	// resolveAddrList is a narrow test seam; production uses the system resolver.
	resolveAddrList func(context.Context, string) ([]net.IPAddr, error)

	lnMu      sync.Mutex
	adminSrv  *http.Server
	listeners []net.Listener
	leases    *leaseManager
}

const (
	// Lease identities are (client IP, account ID), not IP alone: many client
	// networks share one NAT address, and a lease learned by one account must
	// never become authorization for a sibling account.
	maxLeaseClients          = 8192
	maxLearnedHostsPerFilter = 512
	maxPrimaryBasesPerFilter = 32
	// Filters out bare HTTP/2 SETTINGS ACKs (~31B) and PING frames (~39B) on idle
	// TLS tunnels while capturing real HTTP/2 requests/navigations.
	minHTTP2RequestFrameBytes = 45
)

type filterLeaseState struct {
	burstExpires   time.Time
	sessionExpires time.Time
	activePrimary  int
	learnedHosts   map[string]time.Time
	// Base domains (eTLD+1) of hosts whose primary allow-list match opened or
	// extended the current burst, keyed with the burst expiry they were granted
	// under. Discovery may only widen policy inside these zones (plus declared
	// cache zones), so a link clicked during a burst cannot authorize an
	// unrelated site for the rest of the session.
	primaryBases map[string]time.Time
}

type leaseManager struct {
	mu     sync.RWMutex
	leases map[string]map[int]*filterLeaseState
}

func newLeaseManager() *leaseManager {
	return &leaseManager{
		leases: make(map[string]map[int]*filterLeaseState),
	}
}

func (lm *leaseManager) getOrCreateLocked(clientIP string, filterID int, now time.Time) *filterLeaseState {
	// Opportunistic cleanup on state creation. Keep active tunnel reference
	// counts for lifecycle accounting, but expired leases themselves do not stay
	// authorized just because a socket remained open.
	if len(lm.leases) >= maxLeaseClients {
		for ip, fm := range lm.leases {
			for fid, st := range fm {
				if now.After(st.sessionExpires) && now.After(st.burstExpires) {
					delete(fm, fid)
				}
			}
			if len(fm) == 0 {
				delete(lm.leases, ip)
			}
		}
		if _, exists := lm.leases[clientIP]; !exists && len(lm.leases) >= maxLeaseClients {
			return nil // fail closed rather than grow unbounded under churn
		}
	}
	fm, ok := lm.leases[clientIP]
	if !ok {
		fm = make(map[int]*filterLeaseState)
		lm.leases[clientIP] = fm
	}
	st, ok := fm[filterID]
	if !ok {
		st = &filterLeaseState{
			learnedHosts: make(map[string]time.Time),
			primaryBases: make(map[string]time.Time),
		}
		fm[filterID] = st
	}
	return st
}

func (lm *leaseManager) GrantPrimaryActivity(clientIP string, filterID int, host string, burstTTL, sessionTTL time.Duration) {
	if lm == nil || clientIP == "" || filterID <= 0 {
		return
	}
	if burstTTL <= 0 {
		burstTTL = 15 * time.Second
	}
	if sessionTTL <= 0 {
		sessionTTL = 30 * time.Minute
	}
	if sessionTTL < burstTTL {
		sessionTTL = burstTTL
	}
	now := time.Now()
	bExp := now.Add(burstTTL)
	sExp := now.Add(sessionTTL)

	lm.mu.Lock()
	defer lm.mu.Unlock()
	st := lm.getOrCreateLocked(clientIP, filterID, now)
	if st == nil {
		return
	}
	if bExp.After(st.burstExpires) {
		st.burstExpires = bExp
	}
	if sExp.After(st.sessionExpires) {
		st.sessionExpires = sExp
	}
	if base := registrableBaseDomain(host); base != "" {
		if st.primaryBases == nil {
			st.primaryBases = make(map[string]time.Time)
		}
		// Trust the primary's own registrable zone for the whole sliding session,
		// not just the discovery burst: lazy-loaded assets on sibling hosts
		// (static.example.com) arrive long after the first burst.
		if sExp.After(st.primaryBases[base]) {
			st.primaryBases[base] = sExp
		}
		if len(st.primaryBases) > maxPrimaryBasesPerFilter {
			var oldestKey string
			var oldestTime time.Time
			for k, exp := range st.primaryBases {
				if now.After(exp) {
					delete(st.primaryBases, k)
					continue
				}
				if oldestKey == "" || exp.Before(oldestTime) {
					oldestKey = k
					oldestTime = exp
				}
			}
			if len(st.primaryBases) > maxPrimaryBasesPerFilter && oldestKey != "" {
				delete(st.primaryBases, oldestKey)
			}
		}
	}
}

func (lm *leaseManager) BeginPrimaryConn(clientIP string, filterID int) {
	if lm == nil || clientIP == "" || filterID <= 0 {
		return
	}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	st := lm.getOrCreateLocked(clientIP, filterID, time.Now())
	if st != nil {
		st.activePrimary++
	}
}

func (lm *leaseManager) EndPrimaryConn(clientIP string, filterID int) {
	if lm == nil || clientIP == "" || filterID <= 0 {
		return
	}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if fm, ok := lm.leases[clientIP]; ok {
		if st, ok := fm[filterID]; ok && st.activePrimary > 0 {
			st.activePrimary--
		}
	}
}

func (lm *leaseManager) CheckOrLearnDependent(clientIP string, filterID int, host string, sessionTTL time.Duration, declaredCache bool) bool {
	if lm == nil || clientIP == "" || filterID <= 0 {
		return false
	}
	h := normalizeLeaseHost(host)
	if h == "" {
		return false
	}
	if sessionTTL <= 0 {
		sessionTTL = 30 * time.Minute
	}
	base := registrableBaseDomain(h)
	now := time.Now()
	sExp := now.Add(sessionTTL)

	lm.mu.Lock()
	defer lm.mu.Unlock()
	fm, ok := lm.leases[clientIP]
	if !ok {
		return false
	}
	st, ok := fm[filterID]
	if !ok {
		return false
	}

	// Stage 2: Only the exact host actually discovered gets a sliding renewal.
	// An open primary CONNECT tunnel does not override expiry; otherwise a
	// browser keeping one TLS socket open could retain authorization forever.
	if exp, exists := st.learnedHosts[h]; exists && now.Before(exp) {
		st.learnedHosts[h] = sExp
		if base != "" && base != h {
			st.learnedHosts[base] = sExp
		}
		if sExp.After(st.sessionExpires) {
			st.sessionExpires = sExp
		}
		return true
	}
	if base != "" && base != h {
		if exp, exists := st.learnedHosts[base]; exists && now.Before(exp) {
			st.learnedHosts[base] = sExp
			st.learnedHosts[h] = sExp
			if sExp.After(st.sessionExpires) {
				st.sessionExpires = sExp
			}
			return true
		}
	}

	// Stage 1: while the short discovery burst window is open, learning is
	// bounded to zones the operator declared (cache domains/wildcards) and to the
	// base domain of the primary host that opened the burst. An unrelated site
	// clicked during the burst is therefore not authorized for the session; only
	// assets that genuinely depend on a permitted page are.
	baseAuthorized := declaredCache
	if !baseAuthorized && base != "" {
		if exp, exists := st.primaryBases[base]; exists && now.Before(exp) {
			baseAuthorized = true
		}
	}
	// A host under a primary's own base domain stays learnable while the
	// session lease lives. Declared-only and unrelated hosts still need the burst.
	primaryBaseLive := false
	if base != "" {
		if exp, exists := st.primaryBases[base]; exists && now.Before(exp) && now.Before(st.sessionExpires) {
			primaryBaseLive = true
		}
	}
	if now.Before(st.burstExpires) || primaryBaseLive {
		if !baseAuthorized && !primaryBaseLive {
			return false
		}
		if len(st.learnedHosts) >= maxLearnedHostsPerFilter {
			var oldestKey string
			var oldestTime time.Time
			for k, exp := range st.learnedHosts {
				if now.After(exp) {
					delete(st.learnedHosts, k)
					continue
				}
				if oldestKey == "" || exp.Before(oldestTime) {
					oldestKey = k
					oldestTime = exp
				}
			}
			if len(st.learnedHosts) >= maxLearnedHostsPerFilter && oldestKey != "" {
				delete(st.learnedHosts, oldestKey)
			}
		}
		st.learnedHosts[h] = sExp
		if base != "" && base != h && len(st.learnedHosts) < maxLearnedHostsPerFilter {
			st.learnedHosts[base] = sExp
		}
		if sExp.After(st.sessionExpires) {
			st.sessionExpires = sExp
		}
		return true
	}

	return false
}

func (lm *leaseManager) HasSessionLease(clientIP string, filterID int, sessionTTL time.Duration) bool {
	if lm == nil || clientIP == "" || filterID <= 0 {
		return false
	}
	if sessionTTL <= 0 {
		sessionTTL = 30 * time.Minute
	}
	now := time.Now()
	lm.mu.Lock()
	defer lm.mu.Unlock()
	fm, ok := lm.leases[clientIP]
	if !ok {
		return false
	}
	st, ok := fm[filterID]
	if !ok {
		return false
	}
	if now.Before(st.sessionExpires) || now.Before(st.burstExpires) {
		sExp := now.Add(sessionTTL)
		if sExp.After(st.sessionExpires) {
			st.sessionExpires = sExp
		}
		return true
	}
	return false
}

// leaseClientKey isolates volatile dependent-domain authorization by both
// source address and authenticated account. IP-only keys make users behind the
// same LAN/NAT share learned hosts across accounts.
func leaseClientKey(clientIP string, acc *CompiledAccount) string {
	if clientIP == "" || acc == nil {
		return clientIP
	}
	return clientIP + "\x00account:" + strconv.Itoa(acc.ID)
}

func normalizeLeaseHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	return h
}

var (
	ccSecondLevelTLDs = map[string]struct{}{
		"co": {}, "com": {}, "net": {}, "org": {}, "gov": {}, "edu": {}, "ac": {}, "mil": {}, "or": {}, "ne": {}, "go": {},
	}
	multiTenantSuffixes = map[string]struct{}{
		"cloudfront.net": {}, "amazonaws.com": {}, "github.io": {}, "vercel.app": {},
		"netlify.app": {}, "pages.dev": {}, "workers.dev": {}, "firebaseapp.com": {},
		"web.app": {}, "blogspot.com": {}, "wordpress.com": {}, "azureedge.net": {},
	}
)

// registrableBaseDomain extracts a safe zone root for CDN shard matching (e.g.
// media.imgcdn.org -> imgcdn.org) while keeping IPs, ccTLD roots, and shared
// multi-tenant PaaS suffixes exact-host only.
func registrableBaseDomain(host string) string {
	if host == "" {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	tld := parts[len(parts)-1]
	sld := parts[len(parts)-2]
	need := 2
	if len(tld) == 2 {
		if _, ok := ccSecondLevelTLDs[sld]; ok {
			need = 3
		}
	}
	if len(parts) < need {
		return ""
	}
	base := strings.Join(parts[len(parts)-need:], ".")
	if _, shared := multiTenantSuffixes[base]; shared {
		return ""
	}
	return base
}

func (e *Engine) bindPrimaryTunnelHooks(cfg *CompiledConfig, acc *CompiledAccount, host, clientIP string) (func(), func()) {
	nop := func() {}
	if e == nil || e.leases == nil || cfg == nil || clientIP == "" {
		return nop, nil
	}
	leaseKey := leaseClientKey(clientIP, acc)
	primaryFilters := cfg.MatchingPrimaryLeaseFilters(acc, host)
	if len(primaryFilters) == 0 {
		return nop, nil
	}
	for _, pf := range primaryFilters {
		e.leases.BeginPrimaryConn(leaseKey, pf.ID)
	}
	cleanup := func() {
		for _, pf := range primaryFilters {
			e.leases.EndPrimaryConn(leaseKey, pf.ID)
		}
	}
	onClientReq := func() {
		cur := e.Config()
		for _, pf := range primaryFilters {
			burst, sess := pf.CacheBurstTTL, pf.CacheSessionTTL
			if cur != nil {
				if latest, ok := cur.FiltersByID[pf.ID]; ok && latest != nil {
					burst, sess = latest.CacheBurstTTL, latest.CacheSessionTTL
				}
			}
			e.leases.GrantPrimaryActivity(leaseKey, pf.ID, host, burst, sess)
		}
	}
	return cleanup, onClientReq
}

func NewEngine(cfg *CompiledConfig, cfgPath string) *Engine {
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	e := &Engine{
		cfgPath:         cfgPath,
		conns:           make(map[net.Conn]struct{}),
		startTime:       time.Now(),
		activity:        newActivityLog(),
		leases:          newLeaseManager(),
		shutdownDone:    make(chan struct{}),
		shutdownCtx:     shutdownCtx,
		shutdownCancel:  shutdownCancel,
		authLimiter:     newAuthLimiter(shutdownCtx),
		resolveAddrList: net.DefaultResolver.LookupIPAddr,
	}
	e.dns = newDNSCache(func(ctx context.Context, host string) ([]net.IPAddr, error) {
		resolver := e.resolveAddrList
		if resolver == nil {
			resolver = net.DefaultResolver.LookupIPAddr
		}
		return resolver(ctx, host)
	})
	setLogLevel(cfg.Raw.LogLevel)
	e.lastReloadAt.Store(time.Now().UnixMilli())
	e.mu.Store(cfg)
	return e
}

func (e *Engine) Config() *CompiledConfig {
	return e.mu.Load()
}

func (e *Engine) ClearActivity() {
	if e.activity != nil {
		e.activity.Clear()
	}
}

// SetActivityMonitorTTL starts or stops per-request activity capture. The
// panel refreshes it while an operator is watching the portal and stops it
// when the portal has been idle, so an unwatched engine keeps no traffic list.
func (e *Engine) SetActivityMonitorTTL(d time.Duration) {
	if e.activity != nil {
		e.activity.SetMonitorTTL(d)
	}
}

func (e *Engine) ActivityMonitoring() bool {
	return e.activity != nil && e.activity.Monitoring()
}

func (e *Engine) Authenticate(cfg *CompiledConfig, clientIP netip.Addr, username, password, proto string) (*CompiledAccount, bool, bool) {
	acc, needsAuth, ok := cfg.authenticate(e.shutdownCtx, e.authLimiter, clientIP, username, password, proto)
	if needsAuth && !ok {
		e.authFailures.Add(1)
	}
	return acc, needsAuth, ok
}

func (e *Engine) Reload() error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	if e.shuttingDown.Load() {
		return errEngineShuttingDown
	}
	newCfg, err := LoadConfigFile(e.cfgPath)
	if err != nil {
		e.recordReloadFailure(err)
		return err
	}
	oldCfg := e.Config()
	if newCfg.Raw.Version <= oldCfg.Raw.Version {
		return fmt.Errorf("%w: got %d, active %d", ErrStaleConfig, newCfg.Raw.Version, oldCfg.Raw.Version)
	}
	if newCfg.Raw.Listeners != oldCfg.Raw.Listeners || newCfg.Raw.Admin.Listen != oldCfg.Raw.Admin.Listen {
		return fmt.Errorf("%w: listeners and admin.listen cannot be hot-applied", ErrRestartRequired)
	}

	e.connMu.Lock()
	if e.shuttingDown.Load() {
		e.connMu.Unlock()
		return errEngineShuttingDown
	}
	newCfg.authThrottle = oldCfg.authThrottle
	e.mu.Store(newCfg)
	e.connMu.Unlock()
	setLogLevel(newCfg.Raw.LogLevel)
	e.lastReloadAt.Store(time.Now().UnixMilli())
	empty := ""
	e.lastReloadError.Store(&empty)
	return nil
}

func (e *Engine) recordReloadFailure(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	e.lastReloadError.Store(&msg)
}

// acquireConn atomically admits against the current configured maximum. The
// connection is registered before the caller can read or write, allowing
// shutdown to find every active proxy connection.
func (e *Engine) acquireConn(raw net.Conn) bool {
	if raw == nil {
		return false
	}
	e.connMu.Lock()
	defer e.connMu.Unlock()
	if e.shuttingDown.Load() {
		return false
	}
	cfg := e.Config()
	for {
		active := e.activeConns.Load()
		if active >= int64(cfg.MaxConns) {
			return false
		}
		if e.activeConns.CompareAndSwap(active, active+1) {
			e.conns[raw] = struct{}{}
			e.connWG.Add(1)
			e.totalConns.Add(1)
			return true
		}
	}
}

func (e *Engine) releaseConn(raw net.Conn) {
	e.connMu.Lock()
	if _, ok := e.conns[raw]; ok {
		delete(e.conns, raw)
		e.activeConns.Add(-1)
		e.connWG.Done()
	}
	e.connMu.Unlock()
}

// trackConn adds an upstream socket to the force-close set without creating a
// second admission/counter entry.
func (e *Engine) trackConn(raw net.Conn) bool {
	if raw == nil {
		return false
	}
	e.connMu.Lock()
	defer e.connMu.Unlock()
	if e.shuttingDown.Load() {
		return false
	}
	e.conns[raw] = struct{}{}
	return true
}

func (e *Engine) untrackConn(raw net.Conn) {
	e.connMu.Lock()
	delete(e.conns, raw)
	e.connMu.Unlock()
}

func (e *Engine) addListener(ln net.Listener) bool {
	e.lnMu.Lock()
	defer e.lnMu.Unlock()
	if e.shuttingDown.Load() {
		return false
	}
	e.listeners = append(e.listeners, ln)
	return true
}

// HealthMap renders the authenticated liveness payload used by the panel
// watchdog. It stays backward compatible (ok/pid/version/state) and adds the
// fields needed to distinguish a wedged process from a healthy one.
func (e *Engine) HealthMap(w http.ResponseWriter) {
	cfg := e.Config()
	now := time.Now()
	var lastAcceptAgo int64 = -1
	if at := e.lastAcceptAt.Load(); at > 0 {
		lastAcceptAgo = int64(now.Sub(time.UnixMilli(at)).Seconds())
	}
	lastReloadErr := ""
	if p := e.lastReloadError.Load(); p != nil {
		lastReloadErr = *p
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":                   true,
		"pid":                  atomicPid(),
		"version":              EngineVersion,
		"state":                "running",
		"shuttingDown":         e.shuttingDown.Load(),
		"uptimeSeconds":        int64(now.Sub(e.startTime).Seconds()),
		"configVersion":        cfg.Raw.Version,
		"activeConnections":    int(e.activeConns.Load()),
		"maxConnections":       cfg.MaxConns,
		"listeners":            e.ListenerAddrs(),
		"lastAcceptSecondsAgo": lastAcceptAgo,
		"lastReloadError":      lastReloadErr,
	})
}

// PurgeDNSCache drops expired resolver entries; driven by the maintenance loop
// so a long-running engine keeps its cache bounded without waiting for
// eviction on insert.
func (e *Engine) PurgeDNSCache() {
	if e.dns != nil {
		e.dns.PurgeExpired()
	}
}

func (e *Engine) StatusMap() map[string]interface{} {
	cfg := e.Config()
	status := e.baseStatusMap(cfg)
	status["activity"] = e.activity.Snapshot()
	return status
}

// baseStatusMap is the shared shape of /admin/status and /admin/health so a
// watchdog gets identical liveness fields from either endpoint.
func (e *Engine) baseStatusMap(cfg *CompiledConfig) map[string]interface{} {
	now := time.Now()
	var lastAcceptAgo int64 = -1
	if at := e.lastAcceptAt.Load(); at > 0 {
		lastAcceptAgo = int64(now.Sub(time.UnixMilli(at)).Seconds())
	}
	var lastReloadAgo int64 = -1
	if at := e.lastReloadAt.Load(); at > 0 {
		lastReloadAgo = int64(now.Sub(time.UnixMilli(at)).Seconds())
	}
	lastReloadErr := ""
	if p := e.lastReloadError.Load(); p != nil {
		lastReloadErr = *p
	}
	return map[string]interface{}{
		"ok":                    true,
		"pid":                   atomicPid(),
		"uptimeSeconds":         int64(now.Sub(e.startTime).Seconds()),
		"activeConnections":     int(e.activeConns.Load()),
		"totalConnections":      e.totalConns.Load(),
		"blockedRequests":       e.blockedReqs.Load(),
		"bytesIn":               e.bytesIn.Load(),
		"bytesOut":              e.bytesOut.Load(),
		"maxConnections":        cfg.MaxConns,
		"version":               EngineVersion,
		"configVersion":         cfg.Raw.Version,
		"httpEnabled":           cfg.Raw.Listeners.HTTP.Enabled,
		"httpListen":            cfg.Raw.Listeners.HTTP.Listen,
		"socksEnabled":          cfg.Raw.Listeners.SOCKS.Enabled,
		"socksListen":           cfg.Raw.Listeners.SOCKS.Listen,
		"adminListen":           cfg.Raw.Admin.Listen,
		"accounts":              len(cfg.Accounts),
		"filters":               len(cfg.FiltersByID),
		"gateways":              len(cfg.Gateways),
		"activityMonitoring":    e.ActivityMonitoring(),
		"activityWindowSeconds": int64(maxActivityAgeMs / 1000),
		"listeners":             e.ListenerAddrs(),
		"lastAcceptSecondsAgo":  lastAcceptAgo,
		"lastReloadSecondsAgo":  lastReloadAgo,
		"lastReloadError":       lastReloadErr,
		"goroutines":            runtime.NumGoroutine(),
	}
}

// ListenerAddrs reports the addresses of listeners the engine currently owns.
// A health probe compares these against the configured listeners to detect a
// listener that died without the process exiting.
func (e *Engine) ListenerAddrs() []string {
	e.lnMu.Lock()
	defer e.lnMu.Unlock()
	out := make([]string, 0, len(e.listeners))
	for _, ln := range e.listeners {
		if addr := ln.Addr(); addr != nil {
			out = append(out, addr.String())
		}
	}
	return out
}

// MetricsMap powers /admin/metrics: everything the panel dashboard and any
// external monitor needs to judge whether the proxy is healthy under load.
func (e *Engine) MetricsMap() map[string]interface{} {
	cfg := e.Config()
	metrics := e.baseStatusMap(cfg)
	metrics["authFailures"] = e.authFailures.Load()
	metrics["dialFailures"] = e.dialFailures.Load()
	metrics["poolFailovers"] = e.poolFailovers.Load()
	metrics["connRejections"] = e.connRejections.Load()
	metrics["httpRequests"] = e.httpRequests.Load()
	metrics["connectRequests"] = e.connectRequests.Load()
	metrics["socksRequests"] = e.socksRequests.Load()
	metrics["dnsCacheEntries"] = e.dns.Size()
	if at := e.lastAcceptAt.Load(); at > 0 {
		metrics["lastAcceptAt"] = at
	}
	if at := e.lastReloadAt.Load(); at > 0 {
		metrics["lastReloadAt"] = at
	}
	return metrics
}

func (e *Engine) CloseAll() {
	_ = e.Shutdown(defaultShutdownTimeout)
}

func (e *Engine) Shutdown(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}
	e.shutdownOnce.Do(func() {
		deadline := time.Now().Add(timeout)
		e.connMu.Lock()
		e.shuttingDown.Store(true)
		e.connMu.Unlock()
		if e.shutdownCancel != nil {
			e.shutdownCancel()
		}

		e.lnMu.Lock()
		srv := e.adminSrv
		lns := append([]net.Listener(nil), e.listeners...)
		e.listeners = nil
		e.lnMu.Unlock()
		for _, ln := range lns {
			_ = ln.Close()
		}

		if srv != nil {
			adminTimeout := 2 * time.Second
			if remaining := time.Until(deadline); remaining < adminTimeout {
				adminTimeout = remaining
			}
			if adminTimeout > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), adminTimeout)
				if err := srv.Shutdown(ctx); err != nil {
					_ = srv.Close()
				}
				cancel()
			} else {
				_ = srv.Close()
			}
		}

		drained := make(chan struct{})
		go func() {
			e.connWG.Wait()
			close(drained)
		}()
		if remaining := time.Until(deadline); remaining > 0 {
			timer := time.NewTimer(remaining)
			select {
			case <-drained:
			case <-timer.C:
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		select {
		case <-drained:
		default:
			if e.activeConns.Load() == 0 {
				break
			}
			e.shutdownErr = ErrShutdownTimeout
			e.connMu.Lock()
			remaining := make([]net.Conn, 0, len(e.conns))
			for conn := range e.conns {
				remaining = append(remaining, conn)
			}
			e.connMu.Unlock()
			for _, conn := range remaining {
				_ = conn.Close()
			}
			settleTimeout := time.Second
			if remaining := time.Until(deadline); remaining < settleTimeout {
				settleTimeout = remaining
			}
			if settleTimeout > 0 {
				grace := time.NewTimer(settleTimeout)
				select {
				case <-drained:
				case <-grace.C:
				}
				if !grace.Stop() {
					select {
					case <-grace.C:
					default:
					}
				}
			}
		}
		close(e.shutdownDone)
	})
	<-e.shutdownDone
	return e.shutdownErr
}

// ServeConnection handles an accepted connection, auto-detecting SOCKS5 vs HTTP.
func (e *Engine) ServeConnection(raw net.Conn) {
	if raw == nil {
		return
	}
	e.lastAcceptAt.Store(time.Now().UnixMilli())
	if !e.acquireConn(raw) {
		e.connRejections.Add(1)
		writeHTTPError(raw, http.StatusServiceUnavailable, "Connection limit exceeded")
		_ = raw.Close()
		return
	}
	defer e.releaseConn(raw)
	defer raw.Close()

	cfg := e.Config()
	_ = raw.SetDeadline(time.Now().Add(cfg.HeaderTimeout))

	br := bufio.NewReaderSize(raw, 32*1024)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		e.handleSOCKS5(raw, br)
		return
	}
	e.handleHTTP(raw, br)
}

type destinationPolicy struct {
	cfg       *CompiledConfig
	acc       *CompiledAccount
	host      string
	leased    bool
	allowed   atomic.Bool
	denied    atomic.Bool
	deniedErr atomic.Pointer[error]
}

// newDestinationPolicy builds the per-destination dial guard. leased is true when
// the host stage allowed this host through a dependent-domain lease, so the
// address guard accepts an address the allow rules did not name outright.
func newDestinationPolicy(cfg *CompiledConfig, acc *CompiledAccount, host string, leased bool) *destinationPolicy {
	return &destinationPolicy{cfg: cfg, acc: acc, host: host, leased: leased}
}

func (p *destinationPolicy) recordDenied(err error) {
	p.denied.Store(true)
	if err != nil {
		errCopy := err
		p.deniedErr.CompareAndSwap(nil, &errCopy)
	}
}

func (p *destinationPolicy) control(_ string, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("dialer supplied a nonnumeric address %q", host)
	}
	if err := p.cfg.checkDestinationAddress(p.acc, p.host, addr, p.leased); err != nil {
		p.recordDenied(err)
		return err
	}
	p.allowed.Store(true)
	return nil
}

func (p *destinationPolicy) classifyDialError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errBlockedDestination) {
		return err
	}
	return err
}

const upstreamFallbackDelay = 300 * time.Millisecond

type upstreamCandidate struct {
	addr   *net.TCPAddr
	route  OutgoingRoute
	policy *destinationPolicy
}

func (e *Engine) resolveUpstreamAddrs(ctx context.Context, host string) ([]net.IPAddr, error) {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(clean); err == nil {
		return []net.IPAddr{{IP: net.IP(addr.AsSlice()), Zone: addr.Zone()}}, nil
	}
	if e.dns != nil {
		return e.dns.Resolve(ctx, clean)
	}
	resolver := e.resolveAddrList
	if resolver == nil {
		resolver = net.DefaultResolver.LookupIPAddr
	}
	return resolver(ctx, clean)
}

func compileUpstreamCandidates(cfg *CompiledConfig, acc *CompiledAccount, host string, port int, answers []net.IPAddr, policy *destinationPolicy) ([]upstreamCandidate, int) {
	candidates := make([]upstreamCandidate, 0, len(answers))
	denied := 0
	seen := make(map[string]struct{}, len(answers))
	for _, answer := range answers {
		if answer.IP == nil {
			continue
		}
		key := answer.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		addr, err := netip.ParseAddr(answer.IP.String())
		if err != nil {
			continue
		}
		if answer.Zone != "" {
			addr = addr.WithZone(answer.Zone)
		}
		if err := cfg.checkDestinationAddress(acc, host, addr, policy.leased); err != nil {
			denied++
			policy.recordDenied(err)
			continue
		}
		policy.allowed.Store(true)
		route := cfg.SelectRoute(acc, host, addr)
		// If the resolved-address route points to an upstream proxy, keep direct
		// socket candidates unbound to upstream proxy fields (upstream proxy routes
		// are handled in dialUpstreamWithRoute).
		candidates = append(candidates, upstreamCandidate{
			addr:   &net.TCPAddr{IP: answer.IP, Port: port, Zone: answer.Zone},
			route:  route,
			policy: policy,
		})
	}
	return candidates, denied
}

// memberLocalFailure reports whether a dial error was caused by the chosen
// egress member itself (adapter missing, no route out of it) rather than by
// the destination refusing. Only member-local failures justify trying a
// sibling pool member; a refused or timed-out destination must fail the same
// way on every egress.
func memberLocalFailure(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, errEgressInterfaceMissing) ||
		errors.Is(err, errEgressUnreachable) ||
		looksUnreachable(err)
}

func dialUpstreamCandidate(ctx context.Context, cfg *CompiledConfig, candidate upstreamCandidate) (net.Conn, error) {
	ifIdx, err := globalIface.resolveIndex(candidate.route.InterfaceName, candidate.route.InterfaceIndex)
	if err != nil {
		return nil, fmt.Errorf("%w: named adapter %q", err, candidate.route.InterfaceName)
	}
	pol := candidate.policy
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: 60 * time.Second,
		LocalAddr: bindDialAddr(candidate.route.BindIP),
		Control: func(network, address string, rawConn syscall.RawConn) error {
			if ifIdx > 0 {
				if err := bindSocketInterface(network, rawConn, ifIdx); err != nil {
					return err
				}
			}
			if pol != nil {
				return pol.control(network, address, rawConn)
			}
			return nil
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", candidate.addr.String())
	if err != nil {
		return nil, egressDialFailure(cfg, candidate.route, candidate.addr.String(), err)
	}
	return conn, nil
}

type upstreamDialLaneResult struct {
	conn  net.Conn
	route OutgoingRoute
	err   error
}

func (e *Engine) runUpstreamDialLane(ctx context.Context, cfg *CompiledConfig, candidates []upstreamCandidate) upstreamDialLaneResult {
	var lastErr error
	// lastRoute keeps the egress that was actually attempted so a failed dial can
	// still report it. Without this the activity log labels a pinned-request
	// failure "Direct", which hides the interface the operator bound and makes an
	// egress_unreachable drop look like a generic upstream error.
	var lastRoute OutgoingRoute
	for _, candidate := range candidates {
		lastRoute = candidate.route
		conn, err := dialUpstreamCandidate(ctx, cfg, candidate)
		if err == nil {
			if ctx.Err() != nil {
				_ = conn.Close()
				return upstreamDialLaneResult{route: lastRoute, err: ctx.Err()}
			}
			return upstreamDialLaneResult{conn: conn, route: candidate.route}
		}
		if ctx.Err() != nil {
			return upstreamDialLaneResult{route: lastRoute, err: ctx.Err()}
		}
		// Egress pool member failover: when the sticky/round-robin choice lands on
		// a member whose adapter is down or has no route, move the destination to a
		// sibling member instead of failing the request. Every pool member is an
		// interface the operator authorized for this pool, so the retry never
		// widens the egress set. Non-pool pinned routes stay absolute.
		if pool := candidate.route.Pool; pool != nil && memberLocalFailure(err) && len(pool.Members) > 1 {
			for _, member := range pool.Members {
				if member.InterfaceIndex == candidate.route.InterfaceIndex &&
					member.InterfaceName == candidate.route.InterfaceName &&
					member.BindIP.Equal(candidate.route.BindIP) {
					continue
				}
				alt := candidate
				alt.route = member.route()
				altConn, altErr := dialUpstreamCandidate(ctx, cfg, alt)
				if ctx.Err() != nil {
					if altConn != nil {
						_ = altConn.Close()
					}
					return upstreamDialLaneResult{route: alt.route, err: ctx.Err()}
				}
				if altErr == nil {
					if e != nil {
						e.poolFailovers.Add(1)
					}
					logInfof("egress pool %q: member unavailable (%v), failed over to %s", pool.Name, err, alt.route.Label())
					return upstreamDialLaneResult{conn: altConn, route: alt.route}
				}
				if memberLocalFailure(altErr) {
					lastErr = altErr
					continue
				}
				// The sibling reached the destination path but the destination itself
				// refused/failed: no point rotating further members for this address.
				lastErr = altErr
				break
			}
			if lastErr != nil {
				return upstreamDialLaneResult{route: lastRoute, err: lastErr}
			}
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream addresses in dial lane")
	}
	return upstreamDialLaneResult{route: lastRoute, err: lastErr}
}

func (e *Engine) dialUpstreamCandidates(ctx context.Context, cfg *CompiledConfig, candidates []upstreamCandidate) (net.Conn, OutgoingRoute, error) {
	if len(candidates) == 0 {
		return nil, OutgoingRoute{}, errors.New("no usable upstream addresses")
	}
	primaryFamily := 4
	if candidates[0].addr.IP.To4() == nil {
		primaryFamily = 6
	}
	var primary, fallback []upstreamCandidate
	for _, candidate := range candidates {
		family := 4
		if candidate.addr.IP.To4() == nil {
			family = 6
		}
		if family == primaryFamily {
			primary = append(primary, candidate)
		} else {
			fallback = append(fallback, candidate)
		}
	}
	if len(fallback) == 0 {
		result := e.runUpstreamDialLane(ctx, cfg, primary)
		return result.conn, result.route, result.err
	}

	laneCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	primaryCh := make(chan upstreamDialLaneResult)
	fallbackCh := make(chan upstreamDialLaneResult)
	go func() {
		result := e.runUpstreamDialLane(laneCtx, cfg, primary)
		select {
		case primaryCh <- result:
		case <-laneCtx.Done():
			if result.conn != nil {
				_ = result.conn.Close()
			}
		}
	}()

	timer := time.NewTimer(upstreamFallbackDelay)
	defer timer.Stop()
	fallbackStarted := false
	startFallback := func() {
		if fallbackStarted {
			return
		}
		fallbackStarted = true
		go func() {
			result := e.runUpstreamDialLane(laneCtx, cfg, fallback)
			select {
			case fallbackCh <- result:
			case <-laneCtx.Done():
				if result.conn != nil {
					_ = result.conn.Close()
				}
			}
		}()
	}

	var primaryResult, fallbackResult upstreamDialLaneResult
	primaryDone, fallbackDone := false, false
	for !primaryDone || !fallbackDone {
		select {
		case result := <-primaryCh:
			if result.conn != nil {
				return result.conn, result.route, nil
			}
			primaryResult, primaryDone = result, true
			startFallback()
		case result := <-fallbackCh:
			if result.conn != nil {
				return result.conn, result.route, nil
			}
			fallbackResult, fallbackDone = result, true
		case <-timer.C:
			startFallback()
		case <-ctx.Done():
			return nil, OutgoingRoute{}, ctx.Err()
		}
	}
	if primaryResult.conn != nil {
		return primaryResult.conn, primaryResult.route, nil
	}
	if fallbackResult.conn != nil {
		return fallbackResult.conn, fallbackResult.route, nil
	}
	if primaryResult.err != nil {
		return nil, primaryResult.route, primaryResult.err
	}
	return nil, fallbackResult.route, fallbackResult.err
}

func isLocalhostDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func dialGatewaySocket(ctx context.Context, cfg *CompiledConfig, gw *CompiledGateway) (net.Conn, error) {
	ifIdx, err := globalIface.resolveIndex(gw.InterfaceName, gw.InterfaceIndex)
	if err != nil {
		return nil, fmt.Errorf("%w: gateway %q adapter %q", err, gw.Name, gw.InterfaceName)
	}
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: 60 * time.Second,
		LocalAddr: bindDialAddr(gw.BindIP),
		Control: func(network, _ string, rawConn syscall.RawConn) error {
			if ifIdx > 0 {
				return bindSocketInterface(network, rawConn, ifIdx)
			}
			return nil
		},
	}
	return dialer.DialContext(ctx, "tcp", gw.UpstreamAddr)
}

func dialViaHTTPGateway(ctx context.Context, cfg *CompiledConfig, gw *CompiledGateway, host string, port int) (net.Conn, error) {
	conn, err := dialGatewaySocket(ctx, cfg, gw)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(cfg.DialTimeout))
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	var authHeader string
	if gw.Username != "" || gw.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(gw.Username + ":" + gw.Password))
		authHeader = "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%sProxy-Connection: keep-alive\r\n\r\n", target, target, authHeader)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 4096)
	hdr, err := readBoundedHTTPHeader(br, maxHTTPRequestLineBytes, maxHTTPHeaderBytes, maxHTTPHeaderCount)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(bytes.NewReader(hdr), len(hdr)), &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream HTTP gateway %s returned HTTP %d", gw.Name, resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, reader: br}, nil
	}
	return conn, nil
}

func dialViaSOCKS5Gateway(ctx context.Context, cfg *CompiledConfig, gw *CompiledGateway, host string, port int) (net.Conn, error) {
	conn, err := dialGatewaySocket(ctx, cfg, gw)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(cfg.DialTimeout))
	}
	hasAuth := gw.Username != "" || gw.Password != ""
	var greet []byte
	if hasAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 512)
	methodRep := make([]byte, 2)
	if _, err := io.ReadFull(br, methodRep); err != nil || methodRep[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 gateway %s handshake failed", gw.Name)
	}
	switch methodRep[1] {
	case 0x00:
		// No auth required
	case 0x02:
		if !hasAuth {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream SOCKS5 gateway %s requires credentials", gw.Name)
		}
		if len(gw.Username) > 255 || len(gw.Password) > 255 {
			_ = conn.Close()
			return nil, errors.New("SOCKS5 credentials exceed 255 bytes")
		}
		authBuf := make([]byte, 0, 3+len(gw.Username)+len(gw.Password))
		authBuf = append(authBuf, 0x01, byte(len(gw.Username)))
		authBuf = append(authBuf, []byte(gw.Username)...)
		authBuf = append(authBuf, byte(len(gw.Password)))
		authBuf = append(authBuf, []byte(gw.Password)...)
		if _, err := conn.Write(authBuf); err != nil {
			_ = conn.Close()
			return nil, err
		}
		authRep := make([]byte, 2)
		if _, err := io.ReadFull(br, authRep); err != nil || authRep[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream SOCKS5 gateway %s authentication rejected", gw.Name)
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 gateway %s rejected auth methods", gw.Name)
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			v4 := ip.As4()
			req = append(req, 0x01)
			req = append(req, v4[:]...)
		} else {
			v6 := ip.As16()
			req = append(req, 0x04)
			req = append(req, v6[:]...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("destination hostname exceeds SOCKS5 255-byte limit")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	repHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, repHdr); err != nil || repHdr[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 gateway %s connect reply failed", gw.Name)
	}
	// Drain bound address + port from reply
	var skip int
	switch repHdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		alen, lerr := br.ReadByte()
		if lerr != nil {
			_ = conn.Close()
			return nil, lerr
		}
		skip = int(alen) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 gateway %s returned unknown atyp %d", gw.Name, repHdr[3])
	}
	if skip > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(skip)); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if repHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 gateway %s connect failed (code %d)", gw.Name, repHdr[1])
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, reader: br}, nil
	}
	return conn, nil
}

func (e *Engine) checkUpstreamGatewayDestination(ctx context.Context, cfg *CompiledConfig, acc *CompiledAccount, cleanHost string, leased bool) error {
	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		return cfg.checkDestinationAddress(acc, cleanHost, addr, leased)
	}
	if !cfg.AllowPrivateIPs && isLocalhostDomain(cleanHost) {
		return errPrivateDestination
	}
	// When an address-only allow filter is active and the hostname itself did not
	// match a domain rule, resolve locally so CIDR allow/block policies still hold.
	// Every filter the account holds must be considered, not just the primary one;
	// otherwise an address rule in a secondary filter would be skipped here.
	if accountNeedsAddressCheck(cfg, acc, cleanHost) {
		answers, err := e.resolveUpstreamAddrs(ctx, cleanHost)
		if err != nil {
			return err
		}
		policy := newDestinationPolicy(cfg, acc, cleanHost, leased)
		candidates, denied := compileUpstreamCandidates(cfg, acc, cleanHost, 80, answers, policy)
		if len(candidates) == 0 {
			if denied > 0 {
				if dp := policy.deniedErr.Load(); dp != nil {
					return *dp
				}
				return errBlockedDestination
			}
			return errors.New("no usable upstream addresses")
		}
	}
	return nil
}

// accountNeedsAddressCheck reports whether any allow-mode filter the account
// holds enforces address (CIDR) rules that the hostname itself did not satisfy.
func accountNeedsAddressCheck(cfg *CompiledConfig, acc *CompiledAccount, host string) bool {
	if acc == nil {
		return false
	}
	filters := acc.WebFilters
	if len(filters) == 0 && acc.WebFilterID > 0 {
		if wf, ok := cfg.FiltersByID[acc.WebFilterID]; ok && wf != nil {
			filters = []*CompiledFilter{wf}
		}
	}
	for _, wf := range filters {
		if wf.Mode == "allow" && !wf.Matcher.Match(host) && wf.Matcher.hasAddressRules {
			return true
		}
	}
	return false
}

func (e *Engine) dialDirectUpstream(ctx context.Context, cfg *CompiledConfig, acc *CompiledAccount, cleanHost string, port int, forceDirect, leased bool) (net.Conn, OutgoingRoute, error) {
	answers, err := e.resolveUpstreamAddrs(ctx, cleanHost)
	if err != nil {
		return nil, OutgoingRoute{}, err
	}
	policy := newDestinationPolicy(cfg, acc, cleanHost, leased)
	candidates, denied := compileUpstreamCandidates(cfg, acc, cleanHost, port, answers, policy)
	if len(candidates) == 0 {
		if denied > 0 {
			if dp := policy.deniedErr.Load(); dp != nil {
				return nil, OutgoingRoute{}, *dp
			}
			return nil, OutgoingRoute{}, errBlockedDestination
		}
		return nil, OutgoingRoute{}, errors.New("no usable upstream addresses")
	}
	if forceDirect {
		// Dropping an upstream gateway must not drop an egress pin with it: a
		// filter or pool binding stays in force, only unpinned candidates move to
		// the configured default source address.
		for i := range candidates {
			if candidates[i].route.Pinned() {
				continue
			}
			candidates[i].route = OutgoingRoute{BindIP: cfg.DefaultBindIP}
		}
	}
	conn, route, err := e.dialUpstreamCandidates(ctx, cfg, candidates)
	if err != nil {
		e.dialFailures.Add(1)
		return nil, route, policy.classifyDialError(err)
	}
	return conn, route, nil
}

// dialUpstreamWithRoute dials host through the account's route. leased carries
// the host-stage verdict: it is true when a dependent-domain lease, not a
// literal allow rule, admitted the host.
func (e *Engine) dialUpstreamWithRoute(cfg *CompiledConfig, acc *CompiledAccount, host string, port int, leased bool) (net.Conn, OutgoingRoute, error) {
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanHost == "" || port < 1 || port > 65535 {
		return nil, OutgoingRoute{}, errors.New("invalid upstream destination")
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.DialTimeout)
	defer cancel()
	if e.shutdownCtx != nil {
		stop := context.AfterFunc(e.shutdownCtx, cancel)
		defer stop()
	}

	initialAddr, _ := netip.ParseAddr(cleanHost)
	preRoute := cfg.SelectRoute(acc, cleanHost, initialAddr)
	if preRoute.Gateway != nil && (preRoute.Gateway.Type == "http" || preRoute.Gateway.Type == "socks5") {
		if err := e.checkUpstreamGatewayDestination(ctx, cfg, acc, cleanHost, leased); err != nil {
			return nil, preRoute, err
		}
		var conn net.Conn
		var err error
		if preRoute.Gateway.Type == "socks5" {
			conn, err = dialViaSOCKS5Gateway(ctx, cfg, preRoute.Gateway, cleanHost, port)
		} else {
			conn, err = dialViaHTTPGateway(ctx, cfg, preRoute.Gateway, cleanHost, port)
		}
		if err == nil {
			return conn, preRoute, nil
		}
		if preRoute.Gateway.FailoverDirect && directFallbackAllowed(preRoute) {
			// The upstream dial may have consumed the original deadline, so the
			// direct fallback gets its own fresh timeout. A route pinned to an
			// interface or gateway bind never falls back: retrying on the default
			// egress would send traffic the operator bound elsewhere out of a
			// different adapter.
			fallbackCtx, fallbackCancel := context.WithTimeout(context.Background(), cfg.DialTimeout)
			var stopFallback func() bool
			if e.shutdownCtx != nil {
				stopFallback = context.AfterFunc(e.shutdownCtx, fallbackCancel)
			}
			fallbackConn, fallbackRoute, fbErr := e.dialDirectUpstream(fallbackCtx, cfg, acc, cleanHost, port, true, leased)
			if stopFallback != nil {
				stopFallback()
			}
			fallbackCancel()
			if fbErr == nil {
				return fallbackConn, fallbackRoute, nil
			}
			if errors.Is(fbErr, errBlockedDestination) {
				return nil, fallbackRoute, fbErr
			}
		}
		return nil, preRoute, err
	}

	return e.dialDirectUpstream(ctx, cfg, acc, cleanHost, port, false, leased)
}

func (e *Engine) dialUpstream(cfg *CompiledConfig, acc *CompiledAccount, host string, port int) (net.Conn, error) {
	conn, _, err := e.dialUpstreamWithRoute(cfg, acc, host, port, false)
	return conn, err
}

func readBoundedHTTPHeader(br *bufio.Reader, lineLimit, totalLimit, countLimit int) ([]byte, error) {
	header := make([]byte, 0, 4096)
	lineNumber := 0
	headerCount := 0
	for {
		if len(header) >= totalLimit {
			return nil, errHTTPHeaderTooLarge
		}
		fragment, err := br.ReadSlice('\n')
		if lineNumber == 0 && len(header)+len(fragment) > lineLimit {
			return nil, errHTTPHeaderTooLarge
		}
		if len(header)+len(fragment) > totalLimit {
			return nil, errHTTPHeaderTooLarge
		}
		header = append(header, fragment...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(fragment) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		lineNumber++
		line := bytes.TrimSuffix(fragment, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			return header, nil
		}
		if lineNumber > 1 {
			headerCount++
			if headerCount > countLimit {
				return nil, errHTTPHeaderTooLarge
			}
		}
	}
}

func (e *Engine) handleHTTP(raw net.Conn, br *bufio.Reader) {
	defer raw.Close()
	cfg := e.Config()
	_ = raw.SetReadDeadline(time.Now().Add(cfg.HeaderTimeout))
	header, err := readBoundedHTTPHeader(br, maxHTTPRequestLineBytes, maxHTTPHeaderBytes, maxHTTPHeaderCount)
	if err != nil {
		if errors.Is(err, errHTTPHeaderTooLarge) {
			writeHTTPError(raw, http.StatusRequestHeaderFieldsTooLarge, "HTTP headers too large")
		}
		return
	}
	req, err := http.ReadRequest(bufio.NewReaderSize(io.MultiReader(bytes.NewReader(header), br), len(header)))
	if err != nil {
		return
	}
	clientIP := parseRemoteIP(raw.RemoteAddr().String())
	if req.Method == http.MethodConnect {
		e.handleConnect(&bufferedConn{Conn: raw, reader: br}, req, cfg, clientIP)
		return
	}
	e.handlePlainHTTP(raw, req, cfg, clientIP)
}

func (e *Engine) handleConnect(client net.Conn, req *http.Request, cfg *CompiledConfig, clientIP netip.Addr) {
	e.connectRequests.Add(1)
	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		writeHTTPError(client, http.StatusBadRequest, "Invalid port")
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))

	username, password := parseProxyAuth(req.Header.Get("Proxy-Authorization"))
	acc, needsAuth, ok := e.Authenticate(cfg, clientIP, username, password, "http")
	if !ok {
		e.blockedReqs.Add(1)
		status := http.StatusForbidden
		reason := "access_denied"
		if needsAuth {
			status = http.StatusProxyAuthRequired
			reason = "auth_required"
		}
		e.activity.BlockedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, username),
			Host:    host,
			Port:    port,
			Proto:   "https",
			Method:  http.MethodConnect,
			Target:  target,
			Reason:  reason,
			Status:  status,
		})
		if needsAuth {
			_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ATProxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		} else {
			writeHTTPError(client, http.StatusForbidden, "Access denied")
		}
		return
	}
	filterName := cfg.FilterName(acc)
	allowed, reason, decidedBy := cfg.CheckHostFiltered(acc, host, port, clientIP.String(), e.leases)
	if decidedBy != "" {
		filterName = decidedBy
	}
	if !allowed {
		e.blockedReqs.Add(1)
		e.activity.BlockedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, username),
			Host:    host,
			Port:    port,
			Proto:   "https",
			Method:  http.MethodConnect,
			Target:  target,
			Filter:  filterName,
			Reason:  reason,
			Status:  http.StatusForbidden,
		})
		writeHTTPError(client, http.StatusForbidden, "Blocked: "+reason)
		return
	}

	up, route, err := e.dialUpstreamWithRoute(cfg, acc, host, port, reason == "cache_lease")
	if err != nil {
		if errors.Is(err, errBlockedDestination) {
			e.blockedReqs.Add(1)
			e.activity.BlockedDetailed(ActivityMeta{
				Client:  clientIP.String(),
				Account: authName(acc, username),
				Host:    host,
				Port:    port,
				Proto:   "https",
				Method:  http.MethodConnect,
				Target:  target,
				Filter:  filterName,
				Gateway: route.Label(),
				Reason:  classifyDestinationReason(err),
				Status:  http.StatusForbidden,
			})
			writeHTTPError(client, http.StatusForbidden, "Destination blocked")
			return
		}
		e.activity.FailedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, username),
			Host:    host,
			Port:    port,
			Proto:   "https",
			Method:  http.MethodConnect,
			Target:  target,
			Filter:  filterName,
			Gateway: route.Label(),
			Reason:  dialFailureReason(err),
			Status:  http.StatusBadGateway,
		})
		writeHTTPError(client, http.StatusBadGateway, dialFailureMessage(err))
		return
	}
	if !e.trackConn(up) {
		_ = up.Close()
		return
	}
	defer func() {
		_ = up.Close()
		e.untrackConn(up)
	}()

	_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = client.SetDeadline(time.Time{})
	live := e.activity.BeginDetailed(ActivityMeta{
		Client:  clientIP.String(),
		Account: authName(acc, username),
		Host:    host,
		Port:    port,
		Proto:   "https",
		Method:  http.MethodConnect,
		Target:  target,
		Filter:  filterName,
		Gateway: route.Label(),
		Reason:  "allowed",
		Status:  http.StatusOK,
	})
	defer live.Finish()
	cleanupPrimary, onClientReq := e.bindPrimaryTunnelHooks(cfg, acc, host, clientIP.String())
	defer cleanupPrimary()
	e.pipeConns(client, up, cfg.IdleTimeout, live, onClientReq)
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func expects100Continue(header http.Header) bool {
	for _, value := range header.Values("Expect") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "100-continue") {
				return true
			}
		}
	}
	return false
}

func requestsHTTPUpgrade(req *http.Request) bool {
	if len(req.Header.Values("Upgrade")) > 0 {
		return true
	}
	for _, value := range req.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func stripHopByHop(header *http.Header) {
	if connHdr := header.Get("Connection"); connHdr != "" {
		for _, tok := range strings.Split(connHdr, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				header.Del(name)
			}
		}
	}
	header.Del("Proxy-Authorization")
	header.Del("Proxy-Connection")
	header.Del("Proxy-Authenticate")
	header.Del("Keep-Alive")
	header.Del("Te")
	header.Del("Trailer")
	header.Del("Upgrade")
}

func isDirectOriginListenerHit(localAddr net.Addr, req *http.Request) bool {
	if req == nil || req.URL == nil || req.URL.Scheme != "" || req.URL.Host != "" {
		return false
	}
	if localAddr == nil || req.Host == "" {
		return false
	}
	localHost, localPort, err := net.SplitHostPort(localAddr.String())
	if err != nil {
		return false
	}
	reqHost, reqPort, err := net.SplitHostPort(req.Host)
	if err != nil {
		return false
	}
	if reqPort != localPort {
		return false
	}
	lh := strings.Trim(strings.ToLower(localHost), "[]")
	rh := strings.Trim(strings.ToLower(reqHost), "[]")
	return lh == rh || lh == "0.0.0.0" || lh == "::" || rh == "localhost" || rh == "127.0.0.1" || rh == "::1"
}

func serveLocalPacOrNotice(client net.Conn, req *http.Request, cfg *CompiledConfig) {
	pathClean := ""
	if req.URL != nil {
		pathClean = strings.ToLower(req.URL.Path)
	}
	if (req.Method == http.MethodGet || req.Method == http.MethodHead) &&
		(pathClean == "/proxy.pac" || pathClean == "/wpad.dat") && cfg.Raw.ListsDir != "" {
		pacPath := filepath.Join(cfg.Raw.ListsDir, "proxy.pac")
		if info, err := os.Stat(pacPath); err == nil && !info.IsDir() && info.Size() <= 4*1024*1024 {
			if data, readErr := os.ReadFile(pacPath); readErr == nil {
				hdr := fmt.Sprintf(
					"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
					len(data),
				)
				_, _ = io.WriteString(client, hdr)
				if req.Method == http.MethodGet {
					_, _ = client.Write(data)
				}
				return
			}
		}
	}
	writeHTTPError(client, http.StatusBadRequest, "ATProxy forward proxy listener: configure this host:port as an HTTP/SOCKS5 proxy")
}

func (e *Engine) handlePlainHTTP(client net.Conn, req *http.Request, cfg *CompiledConfig, clientIP netip.Addr) bool {
	e.httpRequests.Add(1)
	if requestsHTTPUpgrade(req) {
		writeHTTPError(client, http.StatusNotImplemented, "HTTP Upgrade requests are not supported")
		return false
	}
	if isDirectOriginListenerHit(client.LocalAddr(), req) {
		serveLocalPacOrNotice(client, req, cfg)
		return false
	}
	if req.URL == nil || (req.URL.Host == "" && req.Host == "") {
		writeHTTPError(client, http.StatusBadRequest, "Missing host")
		return false
	}
	host := req.URL.Hostname()
	portStr := req.URL.Port()
	if host == "" {
		if h, p, err := net.SplitHostPort(req.Host); err == nil {
			host, portStr = h, p
		} else {
			host = req.Host
		}
	}
	if portStr == "" {
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		writeHTTPError(client, http.StatusBadRequest, "Invalid port")
		return false
	}

	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	hostPort := host
	if port != 80 {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	targetURL := "http://" + hostPort + reqPath
	if len(targetURL) > 512 {
		targetURL = targetURL[:512]
	}

	username, password := parseProxyAuth(req.Header.Get("Proxy-Authorization"))
	acc, needsAuth, ok := e.Authenticate(cfg, clientIP, username, password, "http")
	if !ok {
		e.blockedReqs.Add(1)
		status := http.StatusForbidden
		reason := "access_denied"
		if needsAuth {
			status = http.StatusProxyAuthRequired
			reason = "auth_required"
		}
		e.activity.BlockedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, username),
			Host:    host,
			Port:    port,
			Proto:   "http",
			Method:  req.Method,
			Target:  targetURL,
			Reason:  reason,
			Status:  status,
		})
		if needsAuth {
			_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ATProxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		} else {
			writeHTTPError(client, http.StatusForbidden, "Access denied")
		}
		return false
	}
	filterName := cfg.FilterName(acc)
	allowed, reason, decidedBy := cfg.CheckHostFiltered(acc, host, port, clientIP.String(), e.leases)
	if decidedBy != "" {
		filterName = decidedBy
	}
	if !allowed {
		e.blockedReqs.Add(1)
		e.activity.BlockedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, username),
			Host:    host,
			Port:    port,
			Proto:   "http",
			Method:  req.Method,
			Target:  targetURL,
			Filter:  filterName,
			Reason:  reason,
			Status:  http.StatusForbidden,
		})
		writeHTTPError(client, http.StatusForbidden, "Blocked: "+reason)
		return false
	}

	// For plain HTTP over an upstream HTTP proxy gateway, forward the request in
	// proxy absolute-URI form so port-80 HTTP works even if the upstream proxy
	// restricts CONNECT to TLS ports.
	var up net.Conn
	var route OutgoingRoute
	var useUpstreamHTTPProxy bool
	initialAddr, _ := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	preRoute := cfg.SelectRoute(acc, host, initialAddr)
	if preRoute.Gateway != nil && preRoute.Gateway.Type == "http" {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.DialTimeout)
		if e.shutdownCtx != nil {
			stop := context.AfterFunc(e.shutdownCtx, cancel)
			defer stop()
		}
		leased := reason == "cache_lease"
		err = e.checkUpstreamGatewayDestination(ctx, cfg, acc, strings.Trim(strings.TrimSpace(host), "[]"), leased)
		if err == nil {
			up, err = dialGatewaySocket(ctx, cfg, preRoute.Gateway)
			if err == nil {
				route = preRoute
				useUpstreamHTTPProxy = true
			} else if preRoute.Gateway.FailoverDirect && directFallbackAllowed(preRoute) {
				up, route, err = e.dialDirectUpstream(ctx, cfg, acc, strings.Trim(strings.TrimSpace(host), "[]"), port, true, leased)
			} else {
				route = preRoute
			}
		} else {
			route = preRoute
		}
		cancel()
	} else {
		up, route, err = e.dialUpstreamWithRoute(cfg, acc, host, port, reason == "cache_lease")
	}

	if err != nil {
		if errors.Is(err, errBlockedDestination) {
			e.blockedReqs.Add(1)
			e.activity.BlockedDetailed(ActivityMeta{
				Client:  clientIP.String(),
				Account: authName(acc, username),
				Host:    host,
				Port:    port,
				Proto:   "http",
				Method:  req.Method,
				Target:  targetURL,
				Filter:  filterName,
				Gateway: route.Label(),
				Reason:  classifyDestinationReason(err),
				Status:  http.StatusForbidden,
			})
			writeHTTPError(client, http.StatusForbidden, "Destination blocked")
			return false
		}
		e.activity.FailedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, username),
			Host:    host,
			Port:    port,
			Proto:   "http",
			Method:  req.Method,
			Target:  targetURL,
			Filter:  filterName,
			Gateway: route.Label(),
			Reason:  dialFailureReason(err),
			Status:  http.StatusBadGateway,
		})
		writeHTTPError(client, http.StatusBadGateway, dialFailureMessage(err))
		return false
	}
	if !e.trackConn(up) {
		_ = up.Close()
		return false
	}
	defer func() {
		_ = up.Close()
		e.untrackConn(up)
	}()

	live := e.activity.BeginDetailed(ActivityMeta{
		Client:  clientIP.String(),
		Account: authName(acc, username),
		Host:    host,
		Port:    port,
		Proto:   "http",
		Method:  req.Method,
		Target:  targetURL,
		Filter:  filterName,
		Gateway: route.Label(),
		Reason:  "allowed",
		Status:  http.StatusOK,
	})
	defer live.Finish()

	stripHopByHop(&req.Header)
	req.RequestURI = ""
	if useUpstreamHTTPProxy && route.Gateway != nil {
		req.URL.Scheme = "http"
		req.URL.Host = hostPort
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
		if route.Gateway.Username != "" || route.Gateway.Password != "" {
			cred := base64.StdEncoding.EncodeToString([]byte(route.Gateway.Username + ":" + route.Gateway.Password))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}
	} else {
		req.URL.Scheme = ""
		req.URL.Host = ""
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
	}
	req.Close = true
	req.Header.Set("Connection", "close")
	req.Trailer = nil
	req.Body = withIdleReader(req.Body, client, cfg.IdleTimeout)
	if req.Body != nil {
		defer req.Body.Close()
	}

	cw := &countingWriter{w: &idleWriter{conn: client, timeout: cfg.IdleTimeout}, counters: []*atomic.Int64{&e.bytesOut, &live.out}}
	if expects100Continue(req.Header) {
		if _, err := io.WriteString(cw, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false
		}
		req.Header.Del("Expect")
	}

	rw := &countingWriter{w: &idleWriter{conn: up, timeout: cfg.IdleTimeout}, counters: []*atomic.Int64{&e.bytesIn, &live.in}}
	var writeErr error
	if useUpstreamHTTPProxy {
		writeErr = req.WriteProxy(rw)
	} else {
		writeErr = req.Write(rw)
	}
	if writeErr != nil {
		live.SetStatus(http.StatusBadGateway)
		writeHTTPError(client, http.StatusBadGateway, "Upstream write failed")
		return false
	}

	_ = up.SetReadDeadline(time.Now().Add(cfg.HeaderTimeout))
	upBr := bufio.NewReaderSize(up, 32*1024)
	var resp *http.Response
	for informational := 0; ; {
		responseHeader, err := readBoundedHTTPHeader(upBr, maxHTTPRequestLineBytes, maxHTTPHeaderBytes, maxHTTPHeaderCount)
		if err != nil {
			live.SetStatus(http.StatusBadGateway)
			if errors.Is(err, errHTTPHeaderTooLarge) {
				writeHTTPError(client, http.StatusBadGateway, "Upstream headers too large")
			} else {
				writeHTTPError(client, http.StatusBadGateway, "Upstream read failed")
			}
			return false
		}
		resp, err = http.ReadResponse(bufio.NewReaderSize(io.MultiReader(bytes.NewReader(responseHeader), upBr), len(responseHeader)), req)
		if err != nil {
			live.SetStatus(http.StatusBadGateway)
			writeHTTPError(client, http.StatusBadGateway, "Upstream read failed")
			return false
		}
		if resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			informational++
			if informational > maxInformationalResponses {
				_ = resp.Body.Close()
				live.SetStatus(http.StatusBadGateway)
				writeHTTPError(client, http.StatusBadGateway, "Too many upstream informational responses")
				return false
			}
			stripHopByHop(&resp.Header)
			resp.Close = false
			if err := resp.Write(cw); err != nil {
				_ = resp.Body.Close()
				return false
			}
			_ = resp.Body.Close()
			_ = up.SetReadDeadline(time.Now().Add(cfg.HeaderTimeout))
			continue
		}
		break
	}
	live.SetStatus(resp.StatusCode)
	resp.Body = withIdleReader(resp.Body, up, cfg.IdleTimeout)
	defer resp.Body.Close()

	stripHopByHop(&resp.Header)
	resp.Close = true
	resp.Trailer = nil
	resp.Header.Set("Connection", "close")
	if err := resp.Write(cw); err != nil {
		return false
	}
	return false
}

func (e *Engine) handleSOCKS5(client net.Conn, br *bufio.Reader) {
	e.socksRequests.Add(1)
	defer client.Close()
	cfg := e.Config()
	clientIP := parseRemoteIP(client.RemoteAddr().String())

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	nMethods := int(hdr[1])
	if nMethods <= 0 {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	hasMethod := func(m byte) bool {
		for _, v := range methods {
			if v == m {
				return true
			}
		}
		return false
	}

	acc, needsAuth, ok := e.Authenticate(cfg, clientIP, "", "", "socks5")
	chosen := byte(0xFF)
	if ok && hasMethod(0x00) {
		chosen = 0x00
	} else if (needsAuth || cfg.HasAuthAccounts) && hasMethod(0x02) {
		chosen = 0x02
	}
	if chosen == 0xFF {
		e.blockedReqs.Add(1)
		reason := "access_denied"
		if needsAuth {
			reason = "auth_required"
		}
		e.activity.BlockedDetailed(ActivityMeta{
			Client: clientIP.String(),
			Host:   "(socks5-handshake)",
			Proto:  "socks5",
			Method: "SOCKS5",
			Reason: reason,
			Status: 407,
		})
		_, _ = client.Write([]byte{5, 0xFF})
		return
	}
	if _, err := client.Write([]byte{5, chosen}); err != nil {
		return
	}

	var socksUser string
	if chosen == 0x02 {
		v, err := br.ReadByte()
		if err != nil || v != 1 {
			return
		}
		uLen, err := br.ReadByte()
		if err != nil {
			return
		}
		uBuf := make([]byte, int(uLen))
		if _, err := io.ReadFull(br, uBuf); err != nil {
			return
		}
		pLen, err := br.ReadByte()
		if err != nil {
			return
		}
		pBuf := make([]byte, int(pLen))
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		socksUser = string(uBuf)
		var authNeeds bool
		acc, authNeeds, ok = e.Authenticate(cfg, clientIP, socksUser, string(pBuf), "socks5")
		if !ok {
			e.blockedReqs.Add(1)
			reason := "access_denied"
			if authNeeds {
				reason = "auth_failed"
			}
			e.activity.BlockedDetailed(ActivityMeta{
				Client:  clientIP.String(),
				Account: socksUser,
				Host:    "(socks5-auth)",
				Proto:   "socks5",
				Method:  "SOCKS5",
				Reason:  reason,
				Status:  407,
			})
			_, _ = client.Write([]byte{1, 0x01})
			return
		}
		if _, err := client.Write([]byte{1, 0x00}); err != nil {
			return
		}
	}

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 5 {
		return
	}
	if reqHdr[1] != 0x01 {
		writeSOCKS5Reply(client, 0x07)
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil || l == 0 {
			writeSOCKS5Reply(client, 0x08)
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		writeSOCKS5Reply(client, 0x08)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])
	target := net.JoinHostPort(host, strconv.Itoa(port))
	filterName := cfg.FilterName(acc)
	allowed, reason, decidedBy := cfg.CheckHostFiltered(acc, host, port, clientIP.String(), e.leases)
	if decidedBy != "" {
		filterName = decidedBy
	}
	if !allowed {
		e.blockedReqs.Add(1)
		e.activity.BlockedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, socksUser),
			Host:    host,
			Port:    port,
			Proto:   "socks5",
			Method:  "SOCKS5",
			Target:  target,
			Filter:  filterName,
			Reason:  reason,
			Status:  403,
		})
		writeSOCKS5Reply(client, 0x02)
		return
	}

	up, route, err := e.dialUpstreamWithRoute(cfg, acc, host, port, reason == "cache_lease")
	if err != nil {
		if errors.Is(err, errBlockedDestination) {
			e.blockedReqs.Add(1)
			e.activity.BlockedDetailed(ActivityMeta{
				Client:  clientIP.String(),
				Account: authName(acc, socksUser),
				Host:    host,
				Port:    port,
				Proto:   "socks5",
				Method:  "SOCKS5",
				Target:  target,
				Filter:  filterName,
				Gateway: route.Label(),
				Reason:  classifyDestinationReason(err),
				Status:  403,
			})
			writeSOCKS5Reply(client, 0x02)
			return
		}
		e.activity.FailedDetailed(ActivityMeta{
			Client:  clientIP.String(),
			Account: authName(acc, socksUser),
			Host:    host,
			Port:    port,
			Proto:   "socks5",
			Method:  "SOCKS5",
			Target:  target,
			Filter:  filterName,
			Gateway: route.Label(),
			Reason:  dialFailureReason(err),
			Status:  502,
		})
		writeSOCKS5Reply(client, 0x05)
		return
	}
	if !e.trackConn(up) {
		_ = up.Close()
		return
	}
	defer func() {
		_ = up.Close()
		e.untrackConn(up)
	}()
	if _, err := client.Write([]byte{5, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	live := e.activity.BeginDetailed(ActivityMeta{
		Client:  clientIP.String(),
		Account: authName(acc, socksUser),
		Host:    host,
		Port:    port,
		Proto:   "socks5",
		Method:  "SOCKS5",
		Target:  target,
		Filter:  filterName,
		Gateway: route.Label(),
		Reason:  "allowed",
		Status:  200,
	})
	defer live.Finish()
	cleanupPrimary, onClientReq := e.bindPrimaryTunnelHooks(cfg, acc, host, clientIP.String())
	defer cleanupPrimary()
	e.pipeConns(&bufferedConn{Conn: client, reader: br}, up, cfg.IdleTimeout, live, onClientReq)
}

func bindDialAddr(ip net.IP) net.Addr {
	if ip == nil {
		return nil
	}
	return &net.TCPAddr{IP: ip}
}

func parseProxyAuth(header string) (string, string) {
	const prefix = "Basic "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return "", ""
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", ""
	}
	return user, pass
}

func writeHTTPError(w io.Writer, status int, msg string) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, http.StatusText(status), len(msg), msg)
}

func writeSOCKS5Reply(w io.Writer, rep byte) {
	_, _ = w.Write([]byte{5, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

type countingWriter struct {
	w        io.Writer
	counters []*atomic.Int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		for _, ctr := range c.counters {
			if ctr != nil {
				ctr.Add(int64(n))
			}
		}
	}
	return n, err
}

type idleWriter struct {
	conn    net.Conn
	timeout time.Duration
}

func (w *idleWriter) Write(p []byte) (int, error) {
	_ = w.conn.SetWriteDeadline(time.Now().Add(w.timeout))
	return w.conn.Write(p)
}

type idleReader struct {
	reader  io.Reader
	conn    net.Conn
	timeout time.Duration
}

func (r *idleReader) Read(p []byte) (int, error) {
	_ = r.conn.SetReadDeadline(time.Now().Add(r.timeout))
	return r.reader.Read(p)
}

func withIdleReader(body io.ReadCloser, conn net.Conn, timeout time.Duration) io.ReadCloser {
	if body == nil || body == http.NoBody {
		return body
	}
	return struct {
		io.Reader
		io.Closer
	}{Reader: &idleReader{reader: body, conn: conn, timeout: timeout}, Closer: body}
}

type copyResult struct {
	err error
	eof bool
}

func (e *Engine) pipeConns(client, upstream net.Conn, idleTimeout time.Duration, live *liveActivity, onClientReq func()) {
	if idleTimeout <= 0 {
		idleTimeout = 5 * time.Minute
	}
	done := make(chan copyResult, 2)
	copyDir := func(dst, src net.Conn, counters []*atomic.Int64, activityHook func()) {
		defer func() {
			// A panic here must still release the waiting pipe; done is buffered
			// and this goroutine sends at most one result on every path.
			if r := recover(); r != nil {
				logErrorf("tunnel copy panic recovered: %v", r)
				done <- copyResult{err: fmt.Errorf("tunnel copy panic: %v", r)}
			}
		}()
		buf := make([]byte, 32*1024)
		var lastActivityUnix int64
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rerr := src.Read(buf)
			if n > 0 {
				if activityHook != nil && n >= minHTTP2RequestFrameBytes {
					if nowUnix := time.Now().Unix(); nowUnix > lastActivityUnix {
						lastActivityUnix = nowUnix
						activityHook()
					}
				}
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				nw, werr := dst.Write(buf[:n])
				if nw > 0 {
					for _, ctr := range counters {
						if ctr != nil {
							ctr.Add(int64(nw))
						}
					}
				}
				if werr != nil {
					done <- copyResult{err: werr}
					return
				}
				if nw != n {
					done <- copyResult{err: io.ErrShortWrite}
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- copyResult{err: rerr, eof: true}
				} else {
					done <- copyResult{err: rerr}
				}
				return
			}
		}
	}
	var liveIn, liveOut *atomic.Int64
	if live != nil {
		liveIn = &live.in
		liveOut = &live.out
	}
	go copyDir(upstream, client, []*atomic.Int64{&e.bytesIn, liveIn}, onClientReq)
	go copyDir(client, upstream, []*atomic.Int64{&e.bytesOut, liveOut}, nil)

	first := <-done
	if !first.eof {
		_ = client.Close()
		_ = upstream.Close()
	}
	<-done
}

func authName(acc *CompiledAccount, username string) string {
	if acc != nil && acc.Username != "" {
		return acc.Username
	}
	if username != "" {
		return username
	}
	return ""
}
