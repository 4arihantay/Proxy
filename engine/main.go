package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var globalPid = atomic.Int64{}

// routes owns the per-interface default routes the engine manages so egress
// interface selection does not depend on the system default route.
// routes is created once the config path is known, because the engine records
// the default routes it writes next to that config and only ever removes rows
// from that record.
var routes *routeManager

func atomicPid() int64 {
	if v := globalPid.Load(); v > 0 {
		return v
	}
	return int64(os.Getpid())
}

func main() {
	configPath := flag.String("config", "engine.config.json", "path to engine.config.json")
	checkConfig := flag.Bool("check", false, "validate config and exit")
	showVersion := flag.Bool("version", false, "print engine version and exit")
	flag.Parse()

	routes = newRouteManager(*configPath)

	if *showVersion {
		fmt.Printf("atproxy-engine %s\n", EngineVersion)
		return
	}

	cfg, err := LoadConfigFile(*configPath)
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}

	if *checkConfig {
		fmt.Printf("OK: config version=%d accounts=%d filters=%d\n", cfg.Raw.Version, len(cfg.Accounts), len(cfg.FiltersByID))
		return
	}

	eng := NewEngine(cfg, *configPath)

	// Install high-metric default routes for configured egress interfaces before
	// accepting traffic so pinned sockets resolve without the system route. This
	// is skipped entirely unless the config asks for it (routeManagement "auto").
	routes.apply(eng.Config())
	if !eng.Config().ManageRoutes {
		logInfof("route management is off: the engine will not modify the system routing table")
	}

	if err := startListeners(eng); err != nil {
		routes.clear()
		eng.CloseAll()
		log.Fatalf("[fatal] start listeners: %v", err)
	}

	logInfof("ATProxy engine %s started (pid=%d, http=%s enabled=%v, socks=%s enabled=%v, admin=%s)",
		EngineVersion,
		atomicPid(),
		cfg.Raw.Listeners.HTTP.Listen,
		cfg.Raw.Listeners.HTTP.Enabled,
		cfg.Raw.Listeners.SOCKS.Listen,
		cfg.Raw.Listeners.SOCKS.Enabled,
		cfg.Raw.Admin.Listen,
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	// Background maintenance: bound the DNS cache by dropping expired entries.
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-eng.shutdownCtx.Done():
				return
			case <-ticker.C:
				eng.PurgeDNSCache()
			}
		}
	}()

	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			logInfof("received SIGHUP, reloading config %s", *configPath)
			if err := eng.Reload(); err != nil {
				logErrorf("reload failed: %v", err)
			} else {
				routes.apply(eng.Config())
				logInfof("reload complete (version=%d)", eng.Config().Raw.Version)
			}
			continue
		}
		logInfof("received signal %v, shutting down", sig)
		routes.clear()
		eng.CloseAll()
		os.Exit(0)
	}
}

func startListeners(eng *Engine) error {
	cfg := eng.Config()

	loopbackAdmin, err := isLoopbackListenAddress(cfg.Raw.Admin.Listen)
	if err != nil {
		return fmt.Errorf("admin listener %s: %w", cfg.Raw.Admin.Listen, err)
	}
	if !loopbackAdmin && strings.TrimSpace(cfg.Raw.Admin.Token) == "" {
		return errors.New("non-loopback admin listener requires a nonempty admin token")
	}
	if cfg.Raw.Admin.Listen != "" {
		if _, err := startAdminServer(eng, cfg.Raw.Admin.Listen); err != nil {
			return fmt.Errorf("admin listener %s: %w", cfg.Raw.Admin.Listen, err)
		}
	}

	// A shared proxy address is one auto-detecting listener. Track addresses
	// actually started, rather than comparing SOCKS with the HTTP spec: when
	// HTTP is disabled but both specs share an address, SOCKS must still start.
	started := make(map[string]bool, 2)
	if cfg.Raw.Listeners.HTTP.Enabled && cfg.Raw.Listeners.HTTP.Listen != "" {
		if err := startProxyListener(eng, cfg.Raw.Listeners.HTTP.Listen); err != nil {
			return fmt.Errorf("http listener %s: %w", cfg.Raw.Listeners.HTTP.Listen, err)
		}
		started[listenerAddressKey(cfg.Raw.Listeners.HTTP.Listen)] = true
	}
	if cfg.Raw.Listeners.SOCKS.Enabled && cfg.Raw.Listeners.SOCKS.Listen != "" &&
		!started[listenerAddressKey(cfg.Raw.Listeners.SOCKS.Listen)] {
		if err := startProxyListener(eng, cfg.Raw.Listeners.SOCKS.Listen); err != nil {
			return fmt.Errorf("socks listener %s: %w", cfg.Raw.Listeners.SOCKS.Listen, err)
		}
	}
	return nil
}

func listenerAddressKey(addr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr)
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func adminAuthorized(eng *Engine, r *http.Request) bool {
	tok := strings.TrimSpace(eng.Config().Raw.Admin.Token)
	if tok == "" {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}
	got := auth[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(tok)) == 1
}

func newAdminHandler(eng *Engine, onShutdown func()) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		// Health is more than "the process answers TCP": it reports whether the
		// proxy listeners are owned by this process and when the last client
		// connection was accepted, so the panel watchdog can restart an engine
		// that is alive but wedged, not only one that exited.
		eng.HealthMap(w)
	})
	mux.HandleFunc("/admin/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, eng.StatusMap())
	})
	mux.HandleFunc("/admin/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, eng.MetricsMap())
	})
	mux.HandleFunc("/admin/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		if err := eng.Reload(); err != nil {
			if errors.Is(err, ErrRestartRequired) {
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"ok":    false,
					"error": err.Error(),
					"code":  "restart_required",
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":    false,
				"error": err.Error(),
			})
			return
		}
		routes.apply(eng.Config())
		cfg := eng.Config()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":       true,
			"accounts": len(cfg.Accounts),
			"filters":  len(cfg.FiltersByID),
			"gateways": len(cfg.Gateways),
			"version":  cfg.Raw.Version,
		})
	})
	mux.HandleFunc("/admin/activity/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		eng.ClearActivity()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/admin/activity/monitor", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		// {"ttlSeconds":N}: N>0 keeps activity capture alive for N seconds
		// (the panel refreshes this while the portal is being watched); N<=0
		// stops capture and clears the ring immediately.
		var body struct {
			TTLSeconds int `json:"ttlSeconds"`
		}
		if r.Body != nil {
			defer r.Body.Close()
			limited := io.LimitReader(r.Body, 4096)
			if err := json.NewDecoder(limited).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid json body"})
				return
			}
		}
		if body.TTLSeconds > 900 {
			body.TTLSeconds = 900
		}
		eng.SetActivityMonitorTTL(time.Duration(body.TTLSeconds) * time.Second)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "monitoring": eng.ActivityMonitoring()})
	})
	mux.HandleFunc("/admin/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthorized(eng, r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		// Flush the acknowledgment before shutdown closes the admin listener.
		// This avoids a fixed sleep consuming the graceful shutdown deadline.
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if onShutdown != nil {
			go onShutdown()
		}
	})
	return mux
}

func startAdminServer(eng *Engine, addr string) (net.Listener, error) {
	cfg := eng.Config()
	loopback, err := isLoopbackListenAddress(addr)
	if err != nil {
		return nil, err
	}
	if !loopback && strings.TrimSpace(cfg.Raw.Admin.Token) == "" {
		return nil, errors.New("non-loopback admin listener requires a nonempty admin token")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if !eng.addListener(ln) {
		_ = ln.Close()
		return nil, errEngineShuttingDown
	}

	srv := &http.Server{
		Addr: ln.Addr().String(),
		Handler: newAdminHandler(eng, func() {
			routes.clear()
			_ = eng.Shutdown(defaultShutdownTimeout)
			os.Exit(0)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}
	eng.lnMu.Lock()
	eng.adminSrv = srv
	eng.lnMu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return ln, nil
}

const (
	initialAcceptBackoff = 5 * time.Millisecond
	maximumAcceptBackoff = time.Second
)

func acceptProxyConnections(eng *Engine, ln net.Listener) {
	backoff := initialAcceptBackoff
	for {
		conn, err := ln.Accept()
		if err != nil {
			if eng.shuttingDown.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Temporary() {
				return
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-eng.shutdownCtx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
			if backoff < maximumAcceptBackoff {
				backoff *= 2
				if backoff > maximumAcceptBackoff {
					backoff = maximumAcceptBackoff
				}
			}
			continue
		}
		backoff = initialAcceptBackoff
		if conn == nil {
			continue
		}
		eng.lastAcceptAt.Store(time.Now().UnixMilli())
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(60 * time.Second)
		}
		go serveConnectionSafely(eng, conn)
	}
}

// serveConnectionSafely isolates a per-connection panic so one malformed client
// cannot take down the proxy for every other user.
func serveConnectionSafely(eng *Engine, conn net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			logErrorf("connection handler panic recovered from %v: %v", conn.RemoteAddr(), r)
			_ = conn.Close()
		}
	}()
	eng.ServeConnection(conn)
}

func startProxyListener(eng *Engine, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if !eng.addListener(ln) {
		_ = ln.Close()
		return errEngineShuttingDown
	}
	go acceptProxyConnections(eng, ln)
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
