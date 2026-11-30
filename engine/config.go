package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const EngineVersion = "4.3.0"

// EngineConfig is the JSON configuration written by the ATProxy control panel.
type EngineConfig struct {
	Version           int             `json:"version"`
	GeneratedAt       string          `json:"generatedAt,omitempty"`
	Listeners         ListenersConfig `json:"listeners"`
	Admin             AdminConfig     `json:"admin"`
	Timeouts          TimeoutsConfig  `json:"timeouts"`
	Limits            LimitsConfig    `json:"limits"`
	DefaultOutgoingIP string          `json:"defaultOutgoingIP"`
	DefaultGatewayID  int             `json:"defaultGatewayId,omitempty"`
	AllowPrivateIPs   bool            `json:"allowPrivateIPs"`
	// RouteManagement decides whether the engine is allowed to touch the system
	// forwarding table at all. "off" (the default) makes the engine fully
	// standalone: it never adds or removes a route, and a pinned egress that
	// cannot carry a destination is dropped instead of escaping through another
	// adapter. "auto" restores the high-metric default routes some operators
	// want, which requires administrator rights.
	RouteManagement string              `json:"routeManagement,omitempty"`
	EgressPools     []EgressPoolConfig  `json:"egressPools,omitempty"`
	ListsDir        string              `json:"listsDir,omitempty"`
	Lists           map[string][]string `json:"lists,omitempty"`
	GlobalBlockList []string            `json:"globalBlockList,omitempty"`
	Gateways        []GatewayConfig     `json:"gateways,omitempty"`
	WebFilters      []WebFilterConfig   `json:"webFilters,omitempty"`
	Accounts        []AccountConfig     `json:"accounts,omitempty"`
	LogLevel        string              `json:"logLevel,omitempty"`
}

type GatewayConfig struct {
	ID             int    `json:"id"`
	Name           string `json:"name"`
	Type           string `json:"type"` // "direct", "http", "socks5"
	Enabled        bool   `json:"enabled"`
	BindIP         string `json:"bindIP,omitempty"`
	InterfaceIndex int    `json:"interfaceIndex,omitempty"`
	// InterfaceName is the durable identity of the egress adapter. Indices
	// change when adapters renumber; the engine re-resolves the live index by
	// name at dial time so VPN reconnects heal without a config rewrite.
	InterfaceName  string   `json:"interfaceName,omitempty"`
	UpstreamAddr   string   `json:"upstreamAddr,omitempty"`
	Username       string   `json:"username,omitempty"`
	Password       string   `json:"password,omitempty"`
	Lists          []string `json:"lists,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	FailoverDirect bool     `json:"failoverDirect,omitempty"`
	Priority       int      `json:"priority,omitempty"`
}

type ListenersConfig struct {
	HTTP  ListenerSpec `json:"http"`
	SOCKS ListenerSpec `json:"socks"`
}

type ListenerSpec struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"`
}

type AdminConfig struct {
	Listen string `json:"listen"`
	Token  string `json:"token,omitempty"`
}

type TimeoutsConfig struct {
	DialSeconds   int `json:"dialSeconds"`
	HeaderSeconds int `json:"headerSeconds"`
	IdleSeconds   int `json:"idleSeconds"`
}

type LimitsConfig struct {
	MaxConcurrentConnections int `json:"maxConcurrentConnections"`
}

type WebFilterConfig struct {
	ID              int      `json:"id"`
	Name            string   `json:"name"`
	Mode            string   `json:"mode"` // "allow" or "block"
	Lists           []string `json:"lists,omitempty"`
	Domains         []string `json:"domains,omitempty"`
	Wildcards       []string `json:"wildcards,omitempty"`
	CacheDomains    []string `json:"cacheDomains,omitempty"`
	CacheWildcards  []string `json:"cacheWildcards,omitempty"`
	CacheTTL        int      `json:"cacheTTL,omitempty"`        // legacy / session TTL fallback in seconds
	CacheBurstTTL   int      `json:"cacheBurstTTL,omitempty"`   // discovery burst window in seconds (default 15)
	CacheSessionTTL int      `json:"cacheSessionTTL,omitempty"` // sliding dependent session TTL in seconds (default 1800)
	AutoLease       bool     `json:"autoLease,omitempty"`       // auto-learn dependent requests during active burst
	BlockLists      []string `json:"blockLists,omitempty"`
	BlockDomains    []string `json:"blockDomains,omitempty"`
	BlockWildcards  []string `json:"blockWildcards,omitempty"`
	OutgoingIP      string   `json:"outgoingIP,omitempty"`
	InterfaceIndex  int      `json:"interfaceIndex,omitempty"`
	InterfaceName   string   `json:"interfaceName,omitempty"`
	GatewayID       int      `json:"gatewayId,omitempty"`
	// EgressPoolID spreads the sites of this filter across several egress
	// interfaces (department-wise multi-WAN). 0 means no pool.
	EgressPoolID int `json:"egressPoolId,omitempty"`
}

// EgressPoolConfig is a named set of egress interfaces the engine can
// distribute traffic across. Members are always interfaces the operator chose:
// a pool member is never replaced by an unauthorized adapter, so load spreading
// can never turn into a leak.
type EgressPoolConfig struct {
	ID       int                `json:"id"`
	Name     string             `json:"name"`
	Strategy string             `json:"strategy,omitempty"` // "sticky" (default) or "round-robin"
	Enabled  bool               `json:"enabled"`
	Members  []EgressPoolMember `json:"members"`
}

type EgressPoolMember struct {
	InterfaceIndex int    `json:"interfaceIndex,omitempty"`
	InterfaceName  string `json:"interfaceName,omitempty"`
	BindIP         string `json:"bindIP,omitempty"`
	Weight         int    `json:"weight,omitempty"` // default 1
}

type AccountConfig struct {
	ID           int      `json:"id"`
	Username     string   `json:"username"`
	PasswordHash string   `json:"passwordHash"`
	Enabled      bool     `json:"enabled"`
	IPLow        string   `json:"ipLow,omitempty"`
	IPHigh       string   `json:"ipHigh,omitempty"`
	Networks     []string `json:"networks,omitempty"`
	OutgoingIP   string   `json:"outgoingIP,omitempty"`
	GatewayID    int      `json:"gatewayId,omitempty"`
	EgressPoolID int      `json:"egressPoolId,omitempty"`
	WebFilterID  int      `json:"webFilterId"`
	WebFilterIDs []int    `json:"webFilterIds,omitempty"`
	AllowHTTP    *bool    `json:"allowHTTP,omitempty"`
	AllowSOCKS   *bool    `json:"allowSOCKS,omitempty"`
	// Omitted allowedPorts intentionally means unrestricted. The strict file
	// decoder rejects null, and compilation rejects an explicitly empty array.
	AllowedPorts []int `json:"allowedPorts,omitempty"`
}

// CompiledConfig is an immutable, pre-indexed snapshot used on the hot path.
type CompiledConfig struct {
	Raw              EngineConfig
	DialTimeout      time.Duration
	HeaderTimeout    time.Duration
	IdleTimeout      time.Duration
	MaxConns         int
	DefaultBindIP    net.IP
	DefaultGatewayID int
	AllowPrivateIPs  bool
	// ManageRoutes is the compiled form of EngineConfig.RouteManagement. When
	// false the engine never creates or deletes a system route.
	ManageRoutes    bool
	EgressPools     []*CompiledPool
	PoolsByID       map[int]*CompiledPool
	GlobalBlock     *HostMatcher
	Gateways        []*CompiledGateway
	GatewaysByID    map[int]*CompiledGateway
	FiltersByID     map[int]*CompiledFilter
	Accounts        []*CompiledAccount
	AccountsByName  map[string]*CompiledAccount
	HasAuthAccounts bool
	HasOpenAccounts bool
	AuthCache       *authCache
	authThrottle    *authThrottler
	LoadedAt        time.Time
}

type CompiledGateway struct {
	ID             int
	Name           string
	Type           string // "direct", "http", "socks5"
	Enabled        bool
	BindIP         net.IP
	InterfaceIndex int
	InterfaceName  string
	UpstreamAddr   string
	Username       string
	Password       string
	RouteMatcher   *HostMatcher
	FailoverDirect bool
	Priority       int
}

type OutgoingRoute struct {
	Gateway        *CompiledGateway
	BindIP         net.IP
	InterfaceIndex int
	InterfaceName  string
	// PoolName records which egress pool selected this member so the activity log
	// can show the operator-configured name instead of a bare IP.
	PoolName string
	// Pool is the owning pool when this route came from pool selection. The dial
	// path uses it to fail over to sibling members when the chosen member's
	// adapter is down; members are all operator-authorized, so switching between
	// them never widens the egress set.
	Pool *CompiledPool
}

func (r OutgoingRoute) Label() string {
	if r.Gateway != nil {
		switch r.Gateway.Type {
		case "http", "socks5":
			return fmt.Sprintf("%s (%s %s)", r.Gateway.Name, strings.ToUpper(r.Gateway.Type), r.Gateway.UpstreamAddr)
		default:
			if r.Gateway.BindIP != nil {
				return fmt.Sprintf("%s (%s)", r.Gateway.Name, r.Gateway.BindIP.String())
			}
			return r.Gateway.Name
		}
	}
	if r.BindIP != nil {
		if r.PoolName != "" {
			return fmt.Sprintf("%s (%s)", r.PoolName, r.BindIP.String())
		}
		if r.InterfaceIndex > 0 {
			return fmt.Sprintf("if %d (%s)", r.InterfaceIndex, r.BindIP.String())
		}
		return r.BindIP.String()
	}
	if r.PoolName != "" {
		if r.InterfaceName != "" {
			return fmt.Sprintf("%s (%s)", r.PoolName, r.InterfaceName)
		}
		return fmt.Sprintf("%s (if %d)", r.PoolName, r.InterfaceIndex)
	}
	if r.InterfaceName != "" {
		return fmt.Sprintf("Adapter %s", r.InterfaceName)
	}
	if r.InterfaceIndex > 0 {
		return fmt.Sprintf("Interface %d", r.InterfaceIndex)
	}
	return "Direct"
}

// Pinned reports whether the route forces a local egress. A pinned route must
// never be replaced by an unpinned fallback: the operator chose that interface,
// and silently dialing out of a different one is exactly the leak the standalone
// policy is meant to prevent.
func (r OutgoingRoute) Pinned() bool {
	return r.InterfaceIndex > 0 || r.InterfaceName != "" || r.BindIP != nil
}

// CompiledPoolMember is one authorized egress interface inside an egress pool.
type CompiledPoolMember struct {
	BindIP         net.IP
	InterfaceIndex int
	InterfaceName  string
	Weight         int
	PoolName       string
	pool           *CompiledPool
}

// CompiledPool spreads an account's or filter's traffic across several egress
// interfaces. Members are always interfaces the operator configured: when the
// chosen member cannot carry a destination the request is denied rather than
// rebalanced onto an interface that was never authorized.
type CompiledPool struct {
	ID          int
	Name        string
	Strategy    string // "sticky" (default) or "round-robin"
	Members     []CompiledPoolMember
	totalWeight int
	cursor      atomic.Uint64
}

// pickMember selects the pool member responsible for a destination.
//
// sticky keeps a host on one interface for the life of the counter, which is
// what a site bound to a VPN adapter needs (TLS sessions and CDN selection are
// source-IP sensitive). round-robin walks the weighted member list so a set of
// US-only sites is spread evenly across the interfaces that can reach them.
func (p *CompiledPool) pickMember(host string, addr netip.Addr) (CompiledPoolMember, bool) {
	if p == nil || len(p.Members) == 0 || p.totalWeight <= 0 {
		return CompiledPoolMember{}, false
	}
	var slot uint64
	if p.Strategy == "round-robin" {
		slot = p.cursor.Add(1) - 1
	} else {
		key := strings.TrimSpace(host)
		if key == "" && addr.IsValid() {
			key = addr.String()
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(strings.ToLower(key)))
		slot = uint64(h.Sum32())
	}
	target := slot % uint64(p.totalWeight)
	var cumulative int
	for _, m := range p.Members {
		cumulative += m.Weight
		if target < uint64(cumulative) {
			return m, true
		}
	}
	return p.Members[len(p.Members)-1], true
}

func (m CompiledPoolMember) route() OutgoingRoute {
	return OutgoingRoute{BindIP: m.BindIP, InterfaceIndex: m.InterfaceIndex, InterfaceName: m.InterfaceName, PoolName: m.PoolName, Pool: m.pool}
}

type LeaseGranter interface {
	GrantPrimaryActivity(clientIP string, filterID int, host string, burstTTL, sessionTTL time.Duration)
	CheckOrLearnDependent(clientIP string, filterID int, host string, sessionTTL time.Duration, declaredCache bool) bool
	HasSessionLease(clientIP string, filterID int, sessionTTL time.Duration) bool
}

type CompiledFilter struct {
	ID              int
	Name            string
	Mode            string // "allow" or "block"
	Matcher         *HostMatcher
	CacheMatcher    *HostMatcher
	CacheBurstTTL   time.Duration
	CacheSessionTTL time.Duration
	AutoLease       bool
	BlockMatcher    *HostMatcher
	OutgoingIP      net.IP
	InterfaceIndex  int
	InterfaceName   string
	GatewayID       int
	EgressPoolID    int
}

type CompiledIPSpan struct {
	Low  netip.Addr
	High netip.Addr
}

type CompiledAccount struct {
	ID           int
	Username     string
	PasswordHash string
	Enabled      bool
	HasIPRange   bool
	IPLow        netip.Addr
	IPHigh       netip.Addr
	Networks     []CompiledIPSpan
	OutgoingIP   net.IP
	GatewayID    int
	EgressPoolID int
	WebFilterID  int
	WebFilterIDs []int
	WebFilters   []*CompiledFilter
	AllowHTTP    bool
	AllowSOCKS   bool
	AllowedPorts map[int]struct{}
}

// HostMatcher performs fast exact, suffix/wildcard, and CIDR matching.
type HostMatcher struct {
	exact    map[string]struct{}
	suffixes map[string]struct{} // stored without leading dot, matches host == s or endsWith("."+s)
	cidrs    []netip.Prefix
	ips      map[netip.Addr]struct{}
	empty    bool

	// Address rules are tracked separately so an allow filter containing CIDRs the
	// hostname cannot match can defer its decision until the dialed IP is known.
	hasAddressRules bool
}

func NewHostMatcher(tokens []string) *HostMatcher {
	m := &HostMatcher{
		exact:    make(map[string]struct{}),
		suffixes: make(map[string]struct{}),
		ips:      make(map[netip.Addr]struct{}),
	}
	for _, raw := range tokens {
		m.Add(raw)
	}
	m.empty = len(m.exact) == 0 && len(m.suffixes) == 0 && len(m.cidrs) == 0 && len(m.ips) == 0
	return m
}

func (m *HostMatcher) Add(raw string) {
	// NewHostMatcher is also used by small standalone helpers. Configuration
	// compilation uses addValidated below and reports malformed tokens instead
	// of silently discarding them.
	_ = m.addValidated(raw)
}

func (m *HostMatcher) addValidated(raw string) error {
	original := strings.TrimSpace(raw)
	s := strings.TrimRight(original, ";")
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
		return nil
	}
	// Strip scheme if accidentally present.
	hadScheme := false
	if idx := strings.Index(s, "://"); idx >= 0 {
		hadScheme = true
		s = s[idx+3:]
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
			}
			m.cidrs = append(m.cidrs, pfx.Masked())
			m.hasAddressRules = true
			m.empty = false
			return nil
		}
		left := s[:idx]
		if _, ipErr := netip.ParseAddr(strings.Trim(left, "[]")); ipErr == nil || !hadScheme {
			return fmt.Errorf("invalid CIDR %q", original)
		}
		// A scheme-qualified URL contributes its host; the path is not a
		// restriction token and must not widen the match.
		s = left
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	// Strip brackets / port.
	if strings.HasPrefix(s, "[") {
		if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
			if !validRulePort(p) {
				return fmt.Errorf("invalid host port in %q", original)
			}
			s = h
		} else if strings.HasSuffix(s, "]") {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		} else {
			return fmt.Errorf("invalid bracketed host %q", original)
		}
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		if !validRulePort(p) {
			return fmt.Errorf("invalid host port in %q", original)
		}
		s = h
	} else if strings.Count(s, ":") == 1 {
		return fmt.Errorf("invalid host or port %q", original)
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" {
		return fmt.Errorf("empty host in %q", original)
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("IP address zones are not supported in host rules: %q", original)
		}
		m.ips[addr.WithZone("").Unmap()] = struct{}{}
		m.hasAddressRules = true
		m.empty = false
		return nil
	}
	wildcard := strings.HasPrefix(s, "*.")
	leadingDot := strings.HasPrefix(s, ".")
	if wildcard {
		s = strings.TrimPrefix(s, "*.")
	} else if leadingDot {
		s = strings.TrimPrefix(s, ".")
	} else if strings.ContainsAny(s, "*[]:/\\?#@ \t\r\n") {
		return fmt.Errorf("invalid host pattern %q", original)
	}
	if s == "" || len(s) > 253 || !validDomainLabels(s) {
		return fmt.Errorf("invalid domain pattern %q", original)
	}
	if wildcard || leadingDot {
		m.suffixes[s] = struct{}{}
	} else {
		// Plain domain matches itself and its subdomains (standard proxy
		// behavior matching CCProxy/Squid dstdomain semantics).
		m.exact[s] = struct{}{}
		m.suffixes[s] = struct{}{}
	}
	m.empty = false
	return nil
}

func validRulePort(port string) bool {
	if port == "" {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func validDomainLabels(s string) bool {
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r >= 0x80 {
				continue
			}
			return false
		}
	}
	return true
}

func newValidatedHostMatcher(tokens []string) (*HostMatcher, error) {
	m := &HostMatcher{
		exact:    make(map[string]struct{}),
		suffixes: make(map[string]struct{}),
		ips:      make(map[netip.Addr]struct{}),
	}
	for _, token := range tokens {
		if err := m.addValidated(token); err != nil {
			return nil, err
		}
	}
	m.empty = len(m.exact) == 0 && len(m.suffixes) == 0 && len(m.cidrs) == 0 && len(m.ips) == 0
	return m, nil
}

func (m *HostMatcher) IsEmpty() bool {
	return m == nil || m.empty
}

func (m *HostMatcher) Match(host string) bool {
	if m == nil || m.empty {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		a := addr.WithZone("").Unmap()
		if _, ok := m.ips[a]; ok {
			return true
		}
		for _, pfx := range m.cidrs {
			if pfx.Contains(a) {
				return true
			}
		}
		return false
	}
	if _, ok := m.exact[h]; ok {
		return true
	}
	// Walk labels left-to-right to check suffix match in O(labels)
	cur := h
	for {
		if _, ok := m.suffixes[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

func (m *HostMatcher) MatchAddr(addr netip.Addr) bool {
	if m == nil || m.empty || !addr.IsValid() {
		return false
	}
	a := addr.WithZone("").Unmap()
	if _, ok := m.ips[a]; ok {
		return true
	}
	for _, pfx := range m.cidrs {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

func DefaultEngineConfig() EngineConfig {
	return EngineConfig{
		Version: 1,
		Listeners: ListenersConfig{
			HTTP:  ListenerSpec{Enabled: true, Listen: "0.0.0.0:8080"},
			SOCKS: ListenerSpec{Enabled: true, Listen: "0.0.0.0:1080"},
		},
		Admin: AdminConfig{
			Listen: "127.0.0.1:18080",
		},
		Timeouts: TimeoutsConfig{
			DialSeconds:   15,
			HeaderSeconds: 30,
			IdleSeconds:   300,
		},
		Limits: LimitsConfig{
			MaxConcurrentConnections: 2048,
		},
		DefaultOutgoingIP: "0.0.0.0",
		AllowPrivateIPs:   false,
		RouteManagement:   "auto",
		LogLevel:          "info",
	}
}

func LoadConfigFile(path string) (*CompiledConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := DefaultEngineConfig()
	if err := decodeEngineConfig(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return CompileConfig(cfg, filepath.Dir(path))
}

// decodeEngineConfig is deliberately stricter than json.Unmarshal: a typo or a
// null security field must fail closed instead of silently removing a policy.
func decodeEngineConfig(data []byte, cfg *EngineConfig) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}

	var document any
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	if err := rejectJSONNulls(document, "$"); err != nil {
		return err
	}
	if err := rejectUnknownJSONFields(document, reflect.TypeOf(*cfg), "$"); err != nil {
		return err
	}

	// These account fields have security-sensitive zero values. Require the
	// writer to state them explicitly; in particular, webFilterId=0 means no
	// filter and must not be the result of a misspelled or missing field.
	var raw struct {
		Accounts []map[string]json.RawMessage `json:"accounts"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for i, account := range raw.Accounts {
		for _, field := range []string{"id", "username", "passwordHash", "enabled", "webFilterId"} {
			if _, ok := account[field]; !ok {
				return fmt.Errorf("accounts[%d].%s is required", i, field)
			}
		}
	}
	return nil
}

func rejectJSONNulls(value any, path string) error {
	switch value := value.(type) {
	case nil:
		return fmt.Errorf("%s must not be null", path)
	case map[string]any:
		for key, child := range value {
			if err := rejectJSONNulls(child, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range value {
			if err := rejectJSONNulls(child, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// encoding/json deliberately matches struct fields case-insensitively. Check
// the decoded document against exact JSON tags as well, so case variants cannot
// silently change security policy while DisallowUnknownFields is enabled.
func rejectUnknownJSONFields(value any, typ reflect.Type, path string) error {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return nil // The typed decoder reports shape mismatches.
		}
		fields := make(map[string]reflect.StructField, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if field.PkgPath != "" {
				continue
			}
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			fields[name] = field
		}
		for key, child := range object {
			field, ok := fields[key]
			if !ok {
				return fmt.Errorf("%s.%s is an unknown field", path, key)
			}
			if err := rejectUnknownJSONFields(child, field.Type, path+"."+key); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if values, ok := value.([]any); ok {
			for i, child := range values {
				if err := rejectUnknownJSONFields(child, typ.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case reflect.Map:
		if object, ok := value.(map[string]any); ok {
			for key, child := range object {
				if err := rejectUnknownJSONFields(child, typ.Elem(), path+"."+key); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func CompileConfig(cfg EngineConfig, baseDir string) (*CompiledConfig, error) {
	if cfg.Version < 0 {
		return nil, errors.New("config version must not be negative")
	}
	if cfg.Timeouts.DialSeconds < 0 || cfg.Timeouts.HeaderSeconds < 0 || cfg.Timeouts.IdleSeconds < 0 {
		return nil, errors.New("timeouts must not be negative")
	}
	if cfg.Timeouts.DialSeconds == 0 {
		cfg.Timeouts.DialSeconds = 15
	}
	if cfg.Timeouts.HeaderSeconds == 0 {
		cfg.Timeouts.HeaderSeconds = 30
	}
	if cfg.Timeouts.IdleSeconds == 0 {
		cfg.Timeouts.IdleSeconds = 300
	}
	if cfg.Limits.MaxConcurrentConnections < 0 {
		return nil, errors.New("maxConcurrentConnections must not be negative")
	}
	if cfg.Limits.MaxConcurrentConnections == 0 {
		cfg.Limits.MaxConcurrentConnections = 2048
	}
	cfg.Admin.Listen = strings.TrimSpace(cfg.Admin.Listen)
	cfg.Listeners.HTTP.Listen = strings.TrimSpace(cfg.Listeners.HTTP.Listen)
	cfg.Listeners.SOCKS.Listen = strings.TrimSpace(cfg.Listeners.SOCKS.Listen)
	if cfg.Admin.Listen == "" {
		cfg.Admin.Listen = "127.0.0.1:18080"
	}
	cfg.Admin.Token = strings.TrimSpace(cfg.Admin.Token)
	if err := validateListenAddress("admin.listen", cfg.Admin.Listen, true); err != nil {
		return nil, err
	}
	loopbackAdmin, err := isLoopbackListenAddress(cfg.Admin.Listen)
	if err != nil {
		return nil, fmt.Errorf("admin.listen: %w", err)
	}
	if !loopbackAdmin && cfg.Admin.Token == "" {
		return nil, errors.New("admin.listen must be loopback or admin.token must be nonempty")
	}
	if err := validateListenAddress("listeners.http.listen", cfg.Listeners.HTTP.Listen, cfg.Listeners.HTTP.Enabled); err != nil {
		return nil, err
	}
	if err := validateListenAddress("listeners.socks.listen", cfg.Listeners.SOCKS.Listen, cfg.Listeners.SOCKS.Enabled); err != nil {
		return nil, err
	}

	defaultBind, err := compileBindIP("defaultOutgoingIP", cfg.DefaultOutgoingIP)
	if err != nil {
		return nil, err
	}

	listsDir := cfg.ListsDir
	if listsDir == "" && baseDir != "" {
		listsDir = filepath.Join(baseDir, "Sites")
	}
	cfg.ListsDir = listsDir

	// Normalize inline list map keys (both with and without .txt, lowercased).
	// Duplicate normalized keys are ambiguous and must not silently overwrite a
	// security list.
	listLookup := make(map[string][]string, len(cfg.Lists))
	for k, vals := range cfg.Lists {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), ".txt"))
		if norm == "" {
			return nil, fmt.Errorf("invalid empty inline list name %q", k)
		}
		if _, exists := listLookup[norm]; exists {
			return nil, fmt.Errorf("duplicate inline list name %q", k)
		}
		listLookup[norm] = vals
	}

	resolveList := func(ref string, allowLiteral bool) ([]string, error) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return nil, errors.New("empty list reference")
		}
		key := strings.ToLower(strings.TrimSuffix(filepath.Base(ref), ".txt"))
		if vals, ok := listLookup[key]; ok {
			return vals, nil
		}
		candidate := ref
		if !filepath.IsAbs(candidate) && listsDir != "" {
			candidate = filepath.Join(listsDir, ref)
		}
		if !strings.HasSuffix(strings.ToLower(candidate), ".txt") {
			if _, err := os.Stat(candidate + ".txt"); err == nil {
				candidate += ".txt"
			}
		}
		raw, err := os.ReadFile(candidate)
		if err == nil {
			return parseListBytes(raw), nil
		}
		if !allowLiteral || strings.HasSuffix(strings.ToLower(ref), ".txt") {
			return nil, fmt.Errorf("referenced list %q was not found", ref)
		}
		// Domains fields historically accept inline host patterns as well as
		// list names. Only those fields may use a valid literal as fallback;
		// GlobalBlockList and WebFilter.Lists are strict list references.
		probe, addErr := newValidatedHostMatcher([]string{ref})
		if addErr != nil || probe.IsEmpty() {
			return nil, fmt.Errorf("list %q was not found", ref)
		}
		return []string{ref}, nil
	}

	cc := &CompiledConfig{
		Raw:             cfg,
		DialTimeout:     time.Duration(cfg.Timeouts.DialSeconds) * time.Second,
		HeaderTimeout:   time.Duration(cfg.Timeouts.HeaderSeconds) * time.Second,
		IdleTimeout:     time.Duration(cfg.Timeouts.IdleSeconds) * time.Second,
		MaxConns:        cfg.Limits.MaxConcurrentConnections,
		DefaultBindIP:   defaultBind,
		AllowPrivateIPs: cfg.AllowPrivateIPs,
		GatewaysByID:    make(map[int]*CompiledGateway),
		FiltersByID:     make(map[int]*CompiledFilter),
		AccountsByName:  make(map[string]*CompiledAccount),
		AuthCache:       newAuthCache(5*time.Minute, 1024),
		authThrottle:    newAuthThrottler(),
		LoadedAt:        time.Now(),
	}

	var globalTokens []string
	for _, ref := range cfg.GlobalBlockList {
		tokens, err := resolveList(ref, false)
		if err != nil {
			return nil, fmt.Errorf("globalBlockList: %w", err)
		}
		globalTokens = append(globalTokens, tokens...)
	}
	cc.GlobalBlock, err = newValidatedHostMatcher(globalTokens)
	if err != nil {
		return nil, fmt.Errorf("globalBlockList: %w", err)
	}

	knownGatewayIDs := make(map[int]struct{}, len(cfg.Gateways))
	for _, gw := range cfg.Gateways {
		if gw.ID <= 0 {
			return nil, errors.New("gateway id must be positive")
		}
		if _, exists := knownGatewayIDs[gw.ID]; exists {
			return nil, fmt.Errorf("duplicate gateway id %d", gw.ID)
		}
		knownGatewayIDs[gw.ID] = struct{}{}
		gwName := strings.TrimSpace(gw.Name)
		if gwName == "" {
			return nil, fmt.Errorf("gateway %d has an empty name", gw.ID)
		}
		gwType := strings.ToLower(strings.TrimSpace(gw.Type))
		if gwType == "" {
			gwType = "direct"
		}
		if gwType != "direct" && gwType != "http" && gwType != "socks5" {
			return nil, fmt.Errorf("gateway %d has invalid type %q", gw.ID, gw.Type)
		}
		if gw.InterfaceIndex < 0 {
			return nil, fmt.Errorf("gateway %d has negative interfaceIndex", gw.ID)
		}
		gwBind, err := compileBindIP(fmt.Sprintf("gateway %d bindIP", gw.ID), gw.BindIP)
		if err != nil {
			return nil, err
		}
		upstreamAddr := strings.TrimSpace(gw.UpstreamAddr)
		if gwType == "http" || gwType == "socks5" {
			if err := validateUpstreamProxyAddr(fmt.Sprintf("gateway %d upstreamAddr", gw.ID), upstreamAddr); err != nil {
				return nil, err
			}
		} else if upstreamAddr != "" {
			return nil, fmt.Errorf("gateway %d direct mode must not set upstreamAddr", gw.ID)
		}
		var routeTokens []string
		for _, ref := range gw.Lists {
			vals, err := resolveList(ref, false)
			if err != nil {
				return nil, fmt.Errorf("gateway %d lists: %w", gw.ID, err)
			}
			routeTokens = append(routeTokens, vals...)
		}
		for _, ref := range gw.Domains {
			vals, err := resolveList(ref, true)
			if err != nil {
				return nil, fmt.Errorf("gateway %d domains: %w", gw.ID, err)
			}
			routeTokens = append(routeTokens, vals...)
		}
		routeMatcher, err := newValidatedHostMatcher(routeTokens)
		if err != nil {
			return nil, fmt.Errorf("gateway %d route rules: %w", gw.ID, err)
		}
		if !gw.Enabled {
			continue
		}
		ifaceName := strings.TrimSpace(gw.InterfaceName)
		if len(ifaceName) > 128 {
			return nil, fmt.Errorf("gateway %d interfaceName is too long", gw.ID)
		}
		cgw := &CompiledGateway{
			ID:             gw.ID,
			Name:           gwName,
			Type:           gwType,
			Enabled:        true,
			BindIP:         gwBind,
			InterfaceIndex: gw.InterfaceIndex,
			InterfaceName:  ifaceName,
			UpstreamAddr:   upstreamAddr,
			Username:       gw.Username,
			Password:       gw.Password,
			RouteMatcher:   routeMatcher,
			FailoverDirect: gw.FailoverDirect,
			Priority:       gw.Priority,
		}
		cc.Gateways = append(cc.Gateways, cgw)
		cc.GatewaysByID[cgw.ID] = cgw
	}
	sort.Slice(cc.Gateways, func(i, j int) bool {
		if cc.Gateways[i].Priority != cc.Gateways[j].Priority {
			return cc.Gateways[i].Priority < cc.Gateways[j].Priority
		}
		return cc.Gateways[i].ID < cc.Gateways[j].ID
	})
	if cfg.DefaultGatewayID < 0 {
		return nil, fmt.Errorf("invalid defaultGatewayId %d", cfg.DefaultGatewayID)
	}
	if cfg.DefaultGatewayID > 0 {
		if _, exists := knownGatewayIDs[cfg.DefaultGatewayID]; !exists {
			return nil, fmt.Errorf("defaultGatewayId references missing gateway %d", cfg.DefaultGatewayID)
		}
		cc.DefaultGatewayID = cfg.DefaultGatewayID
	}

	switch strings.ToLower(strings.TrimSpace(cfg.RouteManagement)) {
	case "", "auto", "on", "managed", "true":
		// Automatic route management is the product default: operators only bind a
		// filter to an interface; the engine manages that interface's route behind
		// the scenes. Explicit "off" remains accepted for legacy/debug configs.
		cc.ManageRoutes = true
	case "off", "none", "false":
		cc.ManageRoutes = false
	default:
		return nil, fmt.Errorf("routeManagement must be \"off\" or \"auto\", got %q", cfg.RouteManagement)
	}

	cc.PoolsByID = make(map[int]*CompiledPool, len(cfg.EgressPools))
	knownPoolIDs := make(map[int]struct{}, len(cfg.EgressPools))
	poolNames := make(map[string]struct{}, len(cfg.EgressPools))
	for _, pool := range cfg.EgressPools {
		if pool.ID <= 0 {
			return nil, errors.New("egress pool id must be positive")
		}
		if _, exists := knownPoolIDs[pool.ID]; exists {
			return nil, fmt.Errorf("duplicate egress pool id %d", pool.ID)
		}
		knownPoolIDs[pool.ID] = struct{}{}
		poolName := strings.TrimSpace(pool.Name)
		if poolName == "" {
			return nil, fmt.Errorf("egress pool %d has an empty name", pool.ID)
		}
		if _, exists := poolNames[strings.ToLower(poolName)]; exists {
			return nil, fmt.Errorf("duplicate egress pool name %q", poolName)
		}
		poolNames[strings.ToLower(poolName)] = struct{}{}
		strategy := strings.ToLower(strings.TrimSpace(pool.Strategy))
		if strategy == "" {
			strategy = "sticky"
		}
		if strategy != "sticky" && strategy != "round-robin" {
			return nil, fmt.Errorf("egress pool %d has invalid strategy %q", pool.ID, pool.Strategy)
		}
		if !pool.Enabled {
			continue
		}
		if len(pool.Members) == 0 {
			return nil, fmt.Errorf("egress pool %d (%s) has no members", pool.ID, poolName)
		}
		memberSeen := make(map[string]struct{}, len(pool.Members))
		cp := &CompiledPool{ID: pool.ID, Name: poolName, Strategy: strategy}
		for i, member := range pool.Members {
			if member.InterfaceIndex < 0 {
				return nil, fmt.Errorf("egress pool %d member %d has negative interfaceIndex", pool.ID, i+1)
			}
			bind, err := compileBindIP(fmt.Sprintf("egress pool %d member %d bindIP", pool.ID, i+1), member.BindIP)
			if err != nil {
				return nil, err
			}
			if member.InterfaceIndex <= 0 && bind == nil {
				return nil, fmt.Errorf("egress pool %d member %d needs an interfaceIndex or a bindIP", pool.ID, i+1)
			}
			weight := member.Weight
			if weight == 0 {
				weight = 1
			}
			if weight < 1 || weight > 1000 {
				return nil, fmt.Errorf("egress pool %d member %d has invalid weight %d", pool.ID, i+1, member.Weight)
			}
			key := fmt.Sprintf("%d/%s", member.InterfaceIndex, bind.String())
			if _, exists := memberSeen[key]; exists {
				return nil, fmt.Errorf("egress pool %d lists interface %d / %s twice", pool.ID, member.InterfaceIndex, bind.String())
			}
			memberSeen[key] = struct{}{}
			memberIface := strings.TrimSpace(member.InterfaceName)
			if len(memberIface) > 128 {
				return nil, fmt.Errorf("egress pool %d member %d interfaceName is too long", pool.ID, i+1)
			}
			cp.Members = append(cp.Members, CompiledPoolMember{
				BindIP:         bind,
				InterfaceIndex: member.InterfaceIndex,
				InterfaceName:  memberIface,
				Weight:         weight,
				PoolName:       poolName,
				pool:           cp,
			})
			cp.totalWeight += weight
		}
		cc.EgressPools = append(cc.EgressPools, cp)
		cc.PoolsByID[cp.ID] = cp
	}

	for _, wf := range cfg.WebFilters {
		if wf.ID <= 0 {
			return nil, errors.New("web filter id must be positive")
		}
		if _, exists := cc.FiltersByID[wf.ID]; exists {
			return nil, fmt.Errorf("duplicate web filter id %d", wf.ID)
		}
		mode := strings.ToLower(strings.TrimSpace(wf.Mode))
		if mode != "allow" && mode != "block" && mode != "route" {
			return nil, fmt.Errorf("web filter %d has invalid mode %q", wf.ID, wf.Mode)
		}
		if wf.GatewayID < 0 {
			return nil, fmt.Errorf("web filter %d has invalid gatewayId %d", wf.ID, wf.GatewayID)
		}
		if wf.GatewayID > 0 {
			if _, exists := knownGatewayIDs[wf.GatewayID]; !exists {
				return nil, fmt.Errorf("web filter %d references missing gateway %d", wf.ID, wf.GatewayID)
			}
		}
		if wf.EgressPoolID < 0 {
			return nil, fmt.Errorf("web filter %d has invalid egressPoolId %d", wf.ID, wf.EgressPoolID)
		}
		if wf.EgressPoolID > 0 {
			if _, enabled := cc.PoolsByID[wf.EgressPoolID]; !enabled {
				if _, exists := knownPoolIDs[wf.EgressPoolID]; exists {
					return nil, fmt.Errorf("web filter %d references disabled egress pool %d; re-enable the pool or clear the filter's pool binding", wf.ID, wf.EgressPoolID)
				}
				return nil, fmt.Errorf("web filter %d references missing egress pool %d", wf.ID, wf.EgressPoolID)
			}
		}
		outgoing, err := compileBindIP(fmt.Sprintf("web filter %d outgoingIP", wf.ID), wf.OutgoingIP)
		if err != nil {
			return nil, err
		}
		var tokens []string
		for _, ref := range wf.Lists {
			vals, err := resolveList(ref, false)
			if err != nil {
				return nil, fmt.Errorf("web filter %d lists: %w", wf.ID, err)
			}
			tokens = append(tokens, vals...)
		}
		for _, ref := range wf.Domains {
			vals, err := resolveList(ref, true)
			if err != nil {
				return nil, fmt.Errorf("web filter %d domains: %w", wf.ID, err)
			}
			tokens = append(tokens, vals...)
		}
		tokens = append(tokens, wf.Wildcards...)
		matcher, err := newValidatedHostMatcher(tokens)
		if err != nil {
			return nil, fmt.Errorf("web filter %d: %w", wf.ID, err)
		}
		if (mode == "allow" || mode == "route") && matcher.IsEmpty() {
			return nil, fmt.Errorf("web filter %d %s list is empty", wf.ID, mode)
		}
		var blockTokens []string
		for _, ref := range wf.BlockLists {
			vals, err := resolveList(ref, false)
			if err != nil {
				return nil, fmt.Errorf("web filter %d blockLists: %w", wf.ID, err)
			}
			blockTokens = append(blockTokens, vals...)
		}
		for _, ref := range wf.BlockDomains {
			vals, err := resolveList(ref, true)
			if err != nil {
				return nil, fmt.Errorf("web filter %d blockDomains: %w", wf.ID, err)
			}
			blockTokens = append(blockTokens, vals...)
		}
		blockTokens = append(blockTokens, wf.BlockWildcards...)
		blockMatcher, err := newValidatedHostMatcher(blockTokens)
		if err != nil {
			return nil, fmt.Errorf("web filter %d block rules: %w", wf.ID, err)
		}
		var cacheTokens []string
		for _, ref := range wf.CacheDomains {
			vals, err := resolveList(ref, true)
			if err != nil {
				return nil, fmt.Errorf("web filter %d cacheDomains: %w", wf.ID, err)
			}
			cacheTokens = append(cacheTokens, vals...)
		}
		cacheTokens = append(cacheTokens, wf.CacheWildcards...)
		cacheMatcher, err := newValidatedHostMatcher(cacheTokens)
		if err != nil {
			return nil, fmt.Errorf("web filter %d cache rules: %w", wf.ID, err)
		}
		sessionTTL := time.Duration(wf.CacheSessionTTL) * time.Second
		if sessionTTL <= 0 {
			if wf.CacheTTL > 0 {
				sessionTTL = time.Duration(wf.CacheTTL) * time.Second
			} else {
				sessionTTL = 30 * time.Minute
			}
		}
		burstTTL := time.Duration(wf.CacheBurstTTL) * time.Second
		if burstTTL <= 0 {
			if wf.CacheTTL > 0 && sessionTTL < 15*time.Second {
				burstTTL = sessionTTL
			} else {
				burstTTL = 15 * time.Second
			}
		}
		if burstTTL > sessionTTL {
			sessionTTL = burstTTL
		}
		filterIfaceName := strings.TrimSpace(wf.InterfaceName)
		if len(filterIfaceName) > 128 {
			return nil, fmt.Errorf("web filter %d interfaceName is too long", wf.ID)
		}
		if wf.InterfaceIndex < 0 {
			return nil, fmt.Errorf("web filter %d has negative interfaceIndex", wf.ID)
		}
		cf := &CompiledFilter{
			ID:              wf.ID,
			Name:            wf.Name,
			Mode:            mode,
			Matcher:         matcher,
			CacheMatcher:    cacheMatcher,
			CacheBurstTTL:   burstTTL,
			CacheSessionTTL: sessionTTL,
			AutoLease:       wf.AutoLease,
			BlockMatcher:    blockMatcher,
			OutgoingIP:      outgoing,
			InterfaceIndex:  wf.InterfaceIndex,
			InterfaceName:   filterIfaceName,
			GatewayID:       wf.GatewayID,
			EgressPoolID:    wf.EgressPoolID,
		}
		cc.FiltersByID[wf.ID] = cf
	}

	accountIDs := make(map[int]struct{}, len(cfg.Accounts))
	usernames := make(map[string]struct{}, len(cfg.Accounts))
	for _, acc := range cfg.Accounts {
		if acc.ID <= 0 {
			return nil, errors.New("account id must be positive")
		}
		if _, exists := accountIDs[acc.ID]; exists {
			return nil, fmt.Errorf("duplicate account id %d", acc.ID)
		}
		accountIDs[acc.ID] = struct{}{}
		username := strings.TrimSpace(acc.Username)
		if username == "" {
			return nil, fmt.Errorf("account %d has an empty username", acc.ID)
		}
		if _, exists := usernames[username]; exists {
			return nil, fmt.Errorf("duplicate account username %q", username)
		}
		usernames[username] = struct{}{}
		filterIDs := make([]int, 0, len(acc.WebFilterIDs)+1)
		if len(acc.WebFilterIDs) > 0 {
			filterIDs = append(filterIDs, acc.WebFilterIDs...)
		} else if acc.WebFilterID > 0 {
			filterIDs = append(filterIDs, acc.WebFilterID)
		}
		filters := make([]*CompiledFilter, 0, len(filterIDs))
		for _, fid := range filterIDs {
			if fid <= 0 {
				continue
			}
			wf, exists := cc.FiltersByID[fid]
			if !exists {
				return nil, fmt.Errorf("account %d references missing web filter %d", acc.ID, fid)
			}
			filters = append(filters, wf)
		}
		if acc.WebFilterID < 0 {
			return nil, fmt.Errorf("account %d has invalid webFilterId %d", acc.ID, acc.WebFilterID)
		}
		if acc.GatewayID < 0 {
			return nil, fmt.Errorf("account %d has invalid gatewayId %d", acc.ID, acc.GatewayID)
		}
		if acc.GatewayID > 0 {
			if _, exists := knownGatewayIDs[acc.GatewayID]; !exists {
				return nil, fmt.Errorf("account %d references missing gateway %d", acc.ID, acc.GatewayID)
			}
		}
		if acc.EgressPoolID < 0 {
			return nil, fmt.Errorf("account %d has invalid egressPoolId %d", acc.ID, acc.EgressPoolID)
		}
		if acc.EgressPoolID > 0 {
			if _, enabled := cc.PoolsByID[acc.EgressPoolID]; !enabled {
				if _, exists := knownPoolIDs[acc.EgressPoolID]; exists {
					return nil, fmt.Errorf("account %d references disabled egress pool %d", acc.ID, acc.EgressPoolID)
				}
				return nil, fmt.Errorf("account %d references missing egress pool %d", acc.ID, acc.EgressPoolID)
			}
		}
		outgoing, err := compileBindIP(fmt.Sprintf("account %d outgoingIP", acc.ID), acc.OutgoingIP)
		if err != nil {
			return nil, err
		}
		passwordHash := strings.TrimSpace(acc.PasswordHash)
		if passwordHash != "" {
			if err := validatePasswordHash(passwordHash); err != nil {
				return nil, fmt.Errorf("account %d passwordHash: %w", acc.ID, err)
			}
		}
		if acc.AllowedPorts != nil && len(acc.AllowedPorts) == 0 {
			return nil, fmt.Errorf("account %d allowedPorts is explicitly empty", acc.ID)
		}
		allowHTTP := acc.AllowHTTP == nil || *acc.AllowHTTP
		allowSOCKS := acc.AllowSOCKS == nil || *acc.AllowSOCKS
		if !allowHTTP && !allowSOCKS {
			return nil, fmt.Errorf("account %d disables both HTTP and SOCKS", acc.ID)
		}
		ca := &CompiledAccount{
			ID:           acc.ID,
			Username:     username,
			PasswordHash: passwordHash,
			Enabled:      acc.Enabled,
			OutgoingIP:   outgoing,
			GatewayID:    acc.GatewayID,
			EgressPoolID: acc.EgressPoolID,
			WebFilterID:  acc.WebFilterID,
			WebFilterIDs: filterIDs,
			WebFilters:   filters,
			AllowHTTP:    allowHTTP,
			AllowSOCKS:   allowSOCKS,
		}
		if acc.IPLow != "" || acc.IPHigh != "" {
			low, high, err := compileIPRange(acc.IPLow, acc.IPHigh)
			if err != nil {
				return nil, fmt.Errorf("account %d IP range: %w", acc.ID, err)
			}
			ca.HasIPRange = true
			ca.IPLow = low
			ca.IPHigh = high
		}
		if len(acc.Networks) > 0 {
			spans, err := compileAccountNetworks(acc.Networks, passwordHash == "")
			if err != nil {
				return nil, fmt.Errorf("account %d networks: %w", acc.ID, err)
			}
			ca.Networks = spans
		}
		if passwordHash == "" {
			if ca.HasIPRange && passwordlessRangeTooBroad(ca.IPLow, ca.IPHigh) {
				return nil, fmt.Errorf("account %d without a password must have a bounded client IP range (IPv4 /16 or IPv6 /64 maximum)", acc.ID)
			}
			if !ca.HasIPRange && len(ca.Networks) == 0 {
				return nil, fmt.Errorf("account %d without a password must have a bounded client IP range or explicit network rules", acc.ID)
			}
		}
		if acc.AllowedPorts != nil {
			ca.AllowedPorts = make(map[int]struct{}, len(acc.AllowedPorts))
			for _, p := range acc.AllowedPorts {
				if p < 1 || p > 65535 {
					return nil, fmt.Errorf("account %d has invalid allowed port %d", acc.ID, p)
				}
				ca.AllowedPorts[p] = struct{}{}
			}
		}
		if !acc.Enabled {
			continue
		}
		cc.Accounts = append(cc.Accounts, ca)
		cc.AccountsByName[ca.Username] = ca
		if ca.PasswordHash != "" {
			cc.HasAuthAccounts = true
		} else {
			cc.HasOpenAccounts = true
		}
	}

	return cc, nil
}

func validateListenAddress(field, addr string, required bool) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s: invalid listen address %q", field, addr)
	}
	if strings.ContainsAny(host, " \t\r\n") || portStr == "" {
		return fmt.Errorf("%s: invalid listen address %q", field, addr)
	}
	for _, r := range portStr {
		if r < '0' || r > '9' {
			return fmt.Errorf("%s: invalid port %q", field, portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s: invalid port %q", field, portStr)
	}
	return nil
}

func isLoopbackListenAddress(addr string) (bool, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false, err
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		// Hostnames are not assumed to be loopback: a nonnumeric admin bind
		// requires the explicit token escape hatch.
		return false, nil
	}
	return ip.IsLoopback(), nil
}

func compileBindIP(field, raw string) (net.IP, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return nil, fmt.Errorf("%s: invalid numeric IP %q", field, raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return nil, nil
	}
	// Bind addresses may legitimately be loopback, private, or link-local.
	// Reject multicast and the non-unicast IPv4 0/8 and broadcast ranges, but
	// leave adapter assignment validation to the OS at socket creation time.
	invalidBind := addr.IsMulticast()
	if addr.Is4() {
		v4 := addr.As4()
		invalidBind = invalidBind || v4[0] == 0 || v4 == [4]byte{255, 255, 255, 255}
	}
	if invalidBind {
		return nil, fmt.Errorf("%s: IP %q is not a usable unicast bind address", field, raw)
	}
	return net.IP(addr.AsSlice()), nil
}

func validateUpstreamProxyAddr(field, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%s is required", field)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("%s: invalid host:port %q", field, raw)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || strings.ContainsAny(host, " \t\r\n/@?#") {
		return fmt.Errorf("%s: invalid host in %q", field, raw)
	}
	if !validRulePort(portStr) {
		return fmt.Errorf("%s: invalid port in %q", field, raw)
	}
	return nil
}

func prefixLastAddr(pfx netip.Prefix) netip.Addr {
	pfx = pfx.Masked()
	addr := pfx.Addr()
	bits := pfx.Bits()
	if addr.Is4() {
		b := addr.As4()
		v := binary.BigEndian.Uint32(b[:])
		if bits < 32 {
			v |= ^uint32(0) >> bits
		}
		binary.BigEndian.PutUint32(b[:], v)
		return netip.AddrFrom4(b)
	}
	b := addr.As16()
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	switch {
	case bits == 0:
		hi = ^uint64(0)
		lo = ^uint64(0)
	case bits < 64:
		hi |= ^uint64(0) >> bits
		lo = ^uint64(0)
	case bits < 128:
		lo |= ^uint64(0) >> (bits - 64)
	}
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return netip.AddrFrom16(b)
}

func maskToPrefixBits(maskStr string, wantBits int) (int, bool) {
	maskAddr, err := netip.ParseAddr(strings.TrimSpace(maskStr))
	if err != nil || maskAddr.Zone() != "" {
		return 0, false
	}
	maskAddr = maskAddr.Unmap()
	if maskAddr.BitLen() != wantBits {
		return 0, false
	}
	raw := maskAddr.AsSlice()
	ones, total := net.IPMask(raw).Size()
	if total != wantBits || (ones == 0 && maskStr != "0.0.0.0" && maskStr != "::") {
		return 0, false
	}
	return ones, true
}

func isTrustedLocalClientPrefix(pfx netip.Prefix) bool {
	pfx = pfx.Masked()
	a := pfx.Addr()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
		if a.Is4() {
			v4 := a.As4()
			switch {
			case v4[0] == 10 && pfx.Bits() >= 8:
				return true
			case v4[0] == 127 && pfx.Bits() >= 8:
				return true
			case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 && pfx.Bits() >= 12:
				return true
			case v4[0] == 192 && v4[1] == 168 && pfx.Bits() >= 16:
				return true
			case v4[0] == 169 && v4[1] == 254 && pfx.Bits() >= 16:
				return true
			}
		} else if a.Is6() {
			if (a.IsLoopback() && pfx.Bits() == 128) ||
				(a.IsPrivate() && pfx.Bits() >= 7) ||
				(a.IsLinkLocalUnicast() && pfx.Bits() >= 10) {
				return true
			}
		}
	}
	// CGNAT 100.64.0.0/10 (Tailscale / Carrier-grade / VPN LANs)
	if a.Is4() {
		v4 := a.As4()
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 && pfx.Bits() >= 10 {
			return true
		}
	}
	return false
}

func compileAccountNetworks(rawRules []string, passwordless bool) ([]CompiledIPSpan, error) {
	spans := make([]CompiledIPSpan, 0, len(rawRules))
	for _, item := range rawRules {
		for _, tok := range strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r'
		}) {
			s := strings.TrimSpace(tok)
			if s == "" {
				continue
			}
			if strings.Contains(s, "/") {
				left, right, _ := strings.Cut(s, "/")
				left = strings.Trim(strings.TrimSpace(left), "[]")
				right = strings.TrimSpace(right)
				var pfx netip.Prefix
				if parsed, err := netip.ParsePrefix(left + "/" + right); err == nil {
					if parsed.Addr().Is4In6() && parsed.Bits() >= 96 {
						parsed = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()-96)
					}
					pfx = parsed.Masked()
				} else if baseAddr, addrErr := netip.ParseAddr(left); addrErr == nil && baseAddr.Zone() == "" {
					baseAddr = baseAddr.Unmap()
					bits, ok := maskToPrefixBits(right, baseAddr.BitLen())
					if !ok {
						return nil, fmt.Errorf("invalid subnet mask in %q", s)
					}
					pfx = netip.PrefixFrom(baseAddr, bits).Masked()
				} else {
					return nil, fmt.Errorf("invalid CIDR network %q", s)
				}
				if passwordless {
					if pfx.Bits() == 0 {
						return nil, fmt.Errorf("passwordless network %q cannot match the entire Internet", s)
					}
					if !isTrustedLocalClientPrefix(pfx) {
						low := pfx.Addr()
						high := prefixLastAddr(pfx)
						if passwordlessRangeTooBroad(low, high) {
							return nil, fmt.Errorf("passwordless public network %q is broader than /16 (IPv4) or /64 (IPv6)", s)
						}
					}
				}
				spans = append(spans, CompiledIPSpan{Low: pfx.Addr(), High: prefixLastAddr(pfx)})
				continue
			}
			if strings.Contains(s, "-") {
				lowRaw, highRaw, _ := strings.Cut(s, "-")
				low, high, err := compileIPRange(lowRaw, highRaw)
				if err != nil {
					return nil, fmt.Errorf("invalid IP range %q: %w", s, err)
				}
				if passwordless && passwordlessRangeTooBroad(low, high) {
					// Check if endpoints form a trusted private prefix
					return nil, fmt.Errorf("passwordless IP range %q is too broad; use CIDR notation for private /8 or /12 subnets", s)
				}
				spans = append(spans, CompiledIPSpan{Low: low, High: high})
				continue
			}
			addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
			if err != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid IP or CIDR %q", s)
			}
			addr = addr.Unmap()
			if addr.IsUnspecified() && passwordless {
				return nil, fmt.Errorf("passwordless network rule %q cannot be unspecified", s)
			}
			spans = append(spans, CompiledIPSpan{Low: addr, High: addr})
		}
	}
	if len(spans) == 0 {
		return nil, errors.New("networks array must contain at least one valid IP or CIDR")
	}
	return spans, nil
}

func compileIPRange(lowRaw, highRaw string) (netip.Addr, netip.Addr, error) {
	lowStr := strings.TrimSpace(lowRaw)
	highStr := strings.TrimSpace(highRaw)
	if lowStr == "" {
		lowStr = highStr
	}
	if highStr == "" {
		highStr = lowStr
	}
	low, err := netip.ParseAddr(lowStr)
	if err != nil || low.Zone() != "" {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid lower address %q", lowStr)
	}
	high, err := netip.ParseAddr(highStr)
	if err != nil || high.Zone() != "" {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid upper address %q", highStr)
	}
	low = low.Unmap()
	high = high.Unmap()
	if low.BitLen() != high.BitLen() {
		return netip.Addr{}, netip.Addr{}, errors.New("lower and upper addresses use different IP families")
	}
	if low.Compare(high) > 0 {
		return netip.Addr{}, netip.Addr{}, errors.New("lower address is greater than upper address")
	}
	return low, high, nil
}

// Passwordless authentication is a trusted-client-scope policy. There is no
// implicit whole-Internet or whole-site bypass: ranges broader than an IPv4
// /16 or an IPv6 /64 are rejected unless a future explicit trusted-scope policy
// is introduced. Compare numeric spans rather than endpoint prefixes so a tiny
// range crossing an alignment boundary is not mistaken for a broad network.
func passwordlessRangeTooBroad(low, high netip.Addr) bool {
	if !low.IsValid() || !high.IsValid() || low.BitLen() != high.BitLen() || low.Compare(high) > 0 {
		return true
	}
	span := subtractUint128(addrToUint128(high), addrToUint128(low))
	if low.Is4() {
		// 2^16 addresses have an inclusive endpoint span of 2^16-1.
		return span.hi != 0 || span.lo > uint64(^uint16(0))
	}
	if low.Is6() {
		// 2^64 addresses have an inclusive endpoint span of 2^64-1.
		return uint128Less(uint128{lo: ^uint64(0)}, span)
	}
	return true
}

func validatePasswordHash(stored string) error {
	parts := strings.Split(stored, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
		return errors.New("unsupported password hash format")
	}
	iters, err := strconv.Atoi(parts[2])
	if err != nil || iters < 10000 || iters > 2000000 {
		return errors.New("PBKDF2 iteration count is outside the supported range")
	}
	salt, err := hex.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return errors.New("invalid PBKDF2 salt")
	}
	expected, err := hex.DecodeString(parts[4])
	if err != nil || len(expected) != sha256.Size {
		return errors.New("invalid PBKDF2 derived key")
	}
	return nil
}

func parseListBytes(data []byte) []string {
	text := string(data)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ';' || r == ',' || r == '|' || r == ' ' || r == '\t' || r == '\r'
		}) {
			if tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

func (a *CompiledAccount) MatchesClientIP(ip netip.Addr) bool {
	if !a.HasIPRange && len(a.Networks) == 0 {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if a.HasIPRange && ip.BitLen() == a.IPLow.BitLen() && ip.Compare(a.IPLow) >= 0 && ip.Compare(a.IPHigh) <= 0 {
		return true
	}
	for _, sp := range a.Networks {
		if ip.BitLen() == sp.Low.BitLen() && ip.Compare(sp.Low) >= 0 && ip.Compare(sp.High) <= 0 {
			return true
		}
	}
	return false
}

func (a *CompiledAccount) bestMatchingSpan(ip netip.Addr) (netip.Addr, netip.Addr, bool) {
	if !ip.IsValid() {
		return netip.Addr{}, netip.Addr{}, false
	}
	ip = ip.WithZone("").Unmap()
	var bestLow, bestHigh netip.Addr
	found := false
	consider := func(low, high netip.Addr) {
		if ip.BitLen() != low.BitLen() || ip.Compare(low) < 0 || ip.Compare(high) > 0 {
			return
		}
		if !found || ipRangeSpanLess(low, high, bestLow, bestHigh) ||
			(!ipRangeSpanLess(bestLow, bestHigh, low, high) && low.Compare(bestLow) < 0) {
			bestLow, bestHigh, found = low, high, true
		}
	}
	if a.HasIPRange {
		consider(a.IPLow, a.IPHigh)
	}
	for _, sp := range a.Networks {
		consider(sp.Low, sp.High)
	}
	return bestLow, bestHigh, found
}

func (a *CompiledAccount) PortAllowed(port int) bool {
	if len(a.AllowedPorts) == 0 {
		return true
	}
	_, ok := a.AllowedPorts[port]
	return ok
}

const maxAuthVerifyConcurrency = 32

// authLimiter is owned by Engine, not by a CompiledConfig snapshot. Reloads
// therefore cannot multiply PBKDF2 concurrency, and shutdown cancels waiters.
type authLimiter struct {
	ctx   context.Context
	slots chan struct{}
}

func newAuthLimiter(ctx context.Context) *authLimiter {
	if ctx == nil {
		ctx = context.Background()
	}
	return &authLimiter{ctx: ctx, slots: make(chan struct{}, maxAuthVerifyConcurrency)}
}

func (l *authLimiter) acquire(ctx context.Context) error {
	if l == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case l.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-l.ctx.Done():
		return l.ctx.Err()
	}
	// A cancelled context and an available slot can be selected together.
	if err := ctx.Err(); err != nil {
		l.release()
		return err
	}
	select {
	case <-l.ctx.Done():
		l.release()
		return l.ctx.Err()
	default:
		return nil
	}
}

func (l *authLimiter) release() {
	if l != nil {
		<-l.slots
	}
}

func (l *authLimiter) cancelled() bool {
	return l != nil && l.ctx.Err() != nil
}

// Authenticate is retained for standalone config users and tests. Live engine
// requests use Engine.Authenticate so verification shares the engine-wide,
// shutdown-cancellable limiter across every reload snapshot.
func (c *CompiledConfig) Authenticate(clientIP netip.Addr, username, password string, proto string) (*CompiledAccount, bool, bool) {
	return c.authenticate(context.Background(), nil, clientIP, username, password, proto)
}

func (c *CompiledConfig) authenticate(ctx context.Context, limiter *authLimiter, clientIP netip.Addr, username, password string, proto string) (*CompiledAccount, bool, bool) {
	if len(c.Accounts) == 0 {
		return nil, false, false
	}

	if username != "" || password != "" {
		reservation, allowed, _ := c.authThrottle.reserve(clientIP)
		if !allowed {
			return nil, true, false
		}
		finishFailure := func() {
			if ctx.Err() != nil || limiter.cancelled() {
				reservation.cancel()
				return
			}
			reservation.finish(false)
		}

		acc, exists := c.AccountsByName[username]
		if username == "" || !exists || acc.PasswordHash == "" {
			_ = c.verifyPassword(ctx, limiter, dummyPasswordHash, password, "", true)
			finishFailure()
			return nil, true, false
		}
		if !c.verifyPassword(ctx, limiter, acc.PasswordHash, password, acc.Username, false) {
			finishFailure()
			return nil, true, false
		}
		reservation.finish(true)
		if !protoAllowed(acc, proto) || !acc.MatchesClientIP(clientIP) {
			return nil, false, false
		}
		return acc, false, true
	}

	// No credentials supplied: check IP-range / passwordless accounts. Prefer
	// containment and then the narrowest 128-bit span before authenticated accounts.
	var best *CompiledAccount
	for _, acc := range c.Accounts {
		if acc.PasswordHash != "" || !protoAllowed(acc, proto) || !acc.MatchesClientIP(clientIP) {
			continue
		}
		if best == nil || passwordlessAccountMoreSpecificForIP(acc, best, clientIP) {
			best = acc
		}
	}
	if best != nil {
		return best, false, true
	}

	for _, acc := range c.Accounts {
		if acc.PasswordHash != "" && protoAllowed(acc, proto) && acc.MatchesClientIP(clientIP) {
			return nil, true, false
		}
	}
	return nil, false, false
}

func (c *CompiledConfig) verifyPassword(ctx context.Context, limiter *authLimiter, stored, password, username string, dummy bool) bool {
	if err := limiter.acquire(ctx); err != nil {
		return false
	}
	defer limiter.release()
	if dummy {
		return VerifyPasswordHash(dummyPasswordHash, password, nil, "")
	}
	return VerifyPasswordHash(stored, password, c.AuthCache, username)
}

func protoAllowed(acc *CompiledAccount, proto string) bool {
	if proto == "socks5" {
		return acc.AllowSOCKS
	}
	return acc.AllowHTTP
}

func passwordlessAccountMoreSpecificForIP(a, b *CompiledAccount, clientIP netip.Addr) bool {
	aLow, aHigh, aOk := a.bestMatchingSpan(clientIP)
	bLow, bHigh, bOk := b.bestMatchingSpan(clientIP)
	if aOk != bOk {
		return aOk
	}
	if !aOk {
		return passwordlessAccountMoreSpecific(a, b)
	}
	aContainsB := ipRangeContains(aLow, aHigh, bLow) && ipRangeContains(aLow, aHigh, bHigh)
	bContainsA := ipRangeContains(bLow, bHigh, aLow) && ipRangeContains(bLow, bHigh, aHigh)
	if aContainsB != bContainsA {
		return bContainsA
	}
	aNarrower := ipRangeSpanLess(aLow, aHigh, bLow, bHigh)
	bNarrower := ipRangeSpanLess(bLow, bHigh, aLow, aHigh)
	if aNarrower != bNarrower {
		return aNarrower
	}
	if cmp := aLow.Compare(bLow); cmp != 0 {
		return cmp < 0
	}
	if cmp := aHigh.Compare(bHigh); cmp != 0 {
		return cmp < 0
	}
	return a.ID < b.ID
}

func passwordlessAccountMoreSpecific(a, b *CompiledAccount) bool {
	if a.HasIPRange != b.HasIPRange {
		return a.HasIPRange
	}
	if !a.HasIPRange {
		return false
	}
	aContainsB := ipRangeContains(a.IPLow, a.IPHigh, b.IPLow) && ipRangeContains(a.IPLow, a.IPHigh, b.IPHigh)
	bContainsA := ipRangeContains(b.IPLow, b.IPHigh, a.IPLow) && ipRangeContains(b.IPLow, b.IPHigh, a.IPHigh)
	if aContainsB != bContainsA {
		return bContainsA
	}
	aNarrower := ipRangeSpanLess(a.IPLow, a.IPHigh, b.IPLow, b.IPHigh)
	bNarrower := ipRangeSpanLess(b.IPLow, b.IPHigh, a.IPLow, a.IPHigh)
	if aNarrower != bNarrower {
		return aNarrower
	}
	// Equal-width overlapping (or identical) ranges need a stable tie-breaker;
	// otherwise account order in the generated config would select the policy.
	if cmp := a.IPLow.Compare(b.IPLow); cmp != 0 {
		return cmp < 0
	}
	if cmp := a.IPHigh.Compare(b.IPHigh); cmp != 0 {
		return cmp < 0
	}
	return a.ID < b.ID
}

func ipRangeContains(low, high, addr netip.Addr) bool {
	return low.IsValid() && high.IsValid() && addr.IsValid() &&
		low.BitLen() == addr.BitLen() && addr.Compare(low) >= 0 && addr.Compare(high) <= 0
}

type uint128 struct {
	hi uint64
	lo uint64
}

func addrToUint128(addr netip.Addr) uint128 {
	if addr.Is4() {
		value := addr.As4()
		return uint128{lo: uint64(binary.BigEndian.Uint32(value[:]))}
	}
	if addr.Is6() {
		value := addr.As16()
		return uint128{hi: binary.BigEndian.Uint64(value[:8]), lo: binary.BigEndian.Uint64(value[8:])}
	}
	return uint128{}
}

func subtractUint128(a, b uint128) uint128 {
	lo := a.lo - b.lo
	hi := a.hi - b.hi
	if a.lo < b.lo {
		hi--
	}
	return uint128{hi: hi, lo: lo}
}

func uint128Less(a, b uint128) bool {
	return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo)
}

func ipRangeSpanLess(aLow, aHigh, bLow, bHigh netip.Addr) bool {
	if !aLow.IsValid() || !aHigh.IsValid() || !bLow.IsValid() || !bHigh.IsValid() ||
		aLow.BitLen() != aHigh.BitLen() || bLow.BitLen() != bHigh.BitLen() {
		return false
	}
	spanA := subtractUint128(addrToUint128(aHigh), addrToUint128(aLow))
	spanB := subtractUint128(addrToUint128(bHigh), addrToUint128(bLow))
	return uint128Less(spanA, spanB)
}

// CheckHost checks global block list and per-account web filter. Address-only
// allow rules are checked again against the numeric address in Dialer.Control.
// Returns (allowed, reason).
func (c *CompiledConfig) CheckHost(acc *CompiledAccount, host string, port int) (bool, string) {
	allowed, reason, _ := c.CheckHostFiltered(acc, host, port, "", nil)
	return allowed, reason
}

// CheckHostClient is CheckHostFiltered without the deciding filter name.
func (c *CompiledConfig) CheckHostClient(acc *CompiledAccount, host string, port int, clientIP string, lm LeaseGranter) (bool, string) {
	allowed, reason, _ := c.CheckHostFiltered(acc, host, port, clientIP, lm)
	return allowed, reason
}

// CheckHostFiltered evaluates the destination policy and also reports which web
// filter decided it, so the activity log names the single filter that allowed or
// denied the request instead of every filter linked to the account. The name is
// empty when no single filter is responsible (global block list, port rule, or
// an allow-list miss shared by several filters).
func (c *CompiledConfig) CheckHostFiltered(acc *CompiledAccount, host string, port int, clientIP string, lm LeaseGranter) (bool, string, string) {
	if port < 1 || port > 65535 || (acc != nil && !acc.PortAllowed(port)) {
		return false, "port_blocked", ""
	}
	if c.GlobalBlock.Match(host) {
		return false, "global_block", ""
	}
	if acc == nil {
		return true, "", ""
	}
	// Volatile dependent-domain leases must be scoped to the authenticated
	// account as well as the source IP (which is often shared behind NAT).
	clientIP = leaseClientKey(clientIP, acc)
	filters := acc.WebFilters
	if len(filters) == 0 && acc.WebFilterID > 0 {
		if wf, ok := c.FiltersByID[acc.WebFilterID]; ok && wf != nil {
			filters = []*CompiledFilter{wf}
		}
	}
	if len(filters) == 0 {
		return true, "", ""
	}

	// 1. Any linked filter's BlockMatcher or block mode matching host denies immediately.
	for _, wf := range filters {
		// Block lists are enforced in every mode. A route-only filter exists to
		// pin an egress, but the domains its operator put on the block list must
		// still be denied; only the allow/list-side policy is skipped.
		if wf.BlockMatcher != nil && !wf.BlockMatcher.IsEmpty() && wf.BlockMatcher.Match(host) {
			return false, "filter_blocked", wf.Name
		}
		if wf.Mode == "route" {
			// Route-only filters never enforce their allow list.
			continue
		}
		if wf.Mode == "block" && wf.Matcher.Match(host) {
			return false, "filter_blocked", wf.Name
		}
	}

	// 2. Compose the allow policy across every linked filter.
	//
	// A block-mode filter denies its own matches (handled above) and adds no
	// permission of its own beyond "not denied". An allow-mode filter is an
	// exhaustive whitelist. When an account links both kinds, the whitelist must
	// still be enforced: previously any block-mode sibling short-circuited this
	// function and let every unlisted site through, which is why an
	// "open selected sites only" policy silently allowed the whole internet.
	hasAllow := false
	allowCount := 0
	var soleAllow *CompiledFilter
	for _, wf := range filters {
		if wf.Mode == "allow" {
			hasAllow = true
			allowCount++
			soleAllow = wf
		}
	}
	if !hasAllow {
		// Only block-mode and/or route-only filters are linked: everything that
		// survived step 1 is permitted.
		return true, "", ""
	}

	// 3. For allow-mode filters, check if at least ONE filter allows the host.
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	_, ipErr := netip.ParseAddr(cleanHost)
	for _, wf := range filters {
		if wf.Mode == "allow" {
			if wf.Matcher.IsEmpty() {
				continue
			}
			if wf.Matcher.Match(host) || (ipErr != nil && wf.Matcher.hasAddressRules) {
				// Primary domain match: open/refresh discovery burst and sliding session lease
				if lm != nil && clientIP != "" && (wf.AutoLease || (wf.CacheMatcher != nil && !wf.CacheMatcher.IsEmpty())) {
					lm.GrantPrimaryActivity(clientIP, wf.ID, cleanHost, wf.CacheBurstTTL, wf.CacheSessionTTL)
				}
				return true, "", wf.Name
			}
		}
	}

	// 4. Check Cache / Dependent domain rules:
	// 4a. AutoLease: learn the hosts a permitted page pulls in and keep them for
	// the sliding session.
	//
	// The operator opted in by turning autoLease on for this filter, and the lease
	// manager still bounds the widening: a host is only learned while the short
	// discovery burst that a primary-domain match opened is live, the per-filter
	// learned-host cap evicts the oldest entries, and the lease expires with the
	// session. Block lists stay enforced above, and 4b below still handles the
	// explicit cache/CDN rules for filters that keep auto-learn off.
	//
	// Without this, an allow filter that lists one site breaks that site: its
	// images, styles and fonts arrive from unrelated CDN hosts (Google Images
	// serves every thumbnail from *.gstatic.com), so the page renders empty.
	for _, wf := range filters {
		if wf.Mode != "allow" || !wf.AutoLease || lm == nil || clientIP == "" {
			continue
		}
		// Learning is bounded: the discovery burst may only lease hosts inside
		// the zones the operator declared, or under the base domain of a primary
		// host that opened the burst. A link clicked during a burst must not
		// authorize an unrelated site for the sliding session.
		declaredCache := cacheCoversHost(wf, cleanHost)
		if !declaredCache {
			if base := registrableBaseDomain(cleanHost); base != "" {
				declaredCache = cacheCoversHost(wf, base)
			}
		}
		if lm.CheckOrLearnDependent(clientIP, wf.ID, cleanHost, wf.CacheSessionTTL, declaredCache) {
			return true, "cache_lease", wf.Name
		}
	}

	// 4b. Explicit cache domain match: allowed across the active/sliding session
	var cacheOwner *CompiledFilter
	for _, wf := range filters {
		if wf.Mode == "allow" && !wf.CacheMatcher.IsEmpty() && wf.CacheMatcher.Match(host) {
			if cacheOwner == nil {
				cacheOwner = wf
			}
			if lm != nil && clientIP != "" && lm.HasSessionLease(clientIP, wf.ID, wf.CacheSessionTTL) {
				return true, "cache_lease", wf.Name
			}
		}
	}
	if cacheOwner != nil {
		return false, "cache_no_lease", cacheOwner.Name
	}

	// No filter allowed it. Name one only when a single allow filter owns the
	// whitelist; with several, the deny is shared and the panel must not imply
	// that one of them permitted the host.
	decidedBy := ""
	if allowCount == 1 && soleAllow != nil {
		decidedBy = soleAllow.Name
	}
	return false, "filter_not_allowed", decidedBy
}

// cacheCoversHost reports whether host falls inside a filter's explicit
// cache/dependent rules. Auto-learn may only widen policy within that set.
func cacheCoversHost(wf *CompiledFilter, host string) bool {
	return wf != nil && wf.CacheMatcher != nil && !wf.CacheMatcher.IsEmpty() && wf.CacheMatcher.Match(host)
}

// MatchingPrimaryLeaseFilters returns allow-mode filters on acc whose primary
// Matcher allows host and that participate in dependent domain leasing.
func (c *CompiledConfig) MatchingPrimaryLeaseFilters(acc *CompiledAccount, host string) []*CompiledFilter {
	if c == nil || acc == nil {
		return nil
	}
	if c.GlobalBlock.Match(host) {
		return nil
	}
	filters := acc.WebFilters
	if len(filters) == 0 && acc.WebFilterID > 0 {
		if wf, ok := c.FiltersByID[acc.WebFilterID]; ok && wf != nil {
			filters = []*CompiledFilter{wf}
		}
	}
	if len(filters) == 0 {
		return nil
	}
	for _, wf := range filters {
		if wf.BlockMatcher != nil && !wf.BlockMatcher.IsEmpty() && wf.BlockMatcher.Match(host) {
			return nil
		}
		if wf.Mode == "block" {
			return nil
		}
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	_, ipErr := netip.ParseAddr(cleanHost)
	var matched []*CompiledFilter
	for _, wf := range filters {
		if wf.Mode == "allow" && !wf.Matcher.IsEmpty() {
			if wf.Matcher.Match(host) || (ipErr != nil && wf.Matcher.hasAddressRules) {
				if wf.AutoLease || (wf.CacheMatcher != nil && !wf.CacheMatcher.IsEmpty()) {
					matched = append(matched, wf)
				}
			}
		}
	}
	return matched
}

func (c *CompiledConfig) FilterName(acc *CompiledAccount) string {
	if acc == nil {
		return ""
	}
	filters := acc.WebFilters
	if len(filters) == 0 && acc.WebFilterID > 0 {
		if wf := c.FiltersByID[acc.WebFilterID]; wf != nil {
			filters = []*CompiledFilter{wf}
		}
	}
	if len(filters) == 0 {
		return ""
	}
	if len(filters) == 1 {
		return filters[0].Name
	}
	names := make([]string, 0, len(filters))
	for _, f := range filters {
		names = append(names, f.Name)
	}
	return strings.Join(names, ", ")
}

// SelectRoute chooses the outbound gateway or source bind IP for a request:
//  1. account.GatewayID (if enabled) or account.OutgoingIP
//  2. the egress bound to a filter that governs this destination (gateway, then
//     the filter's own interface/bind IP, then its egress pool)
//  3. the account's egress pool
//  4. first enabled Gateway whose domain/list routing rules match destination
//  5. engine DefaultGatewayID (if enabled) or DefaultBindIP
//
// Step 2 has to consider every way the host can be permitted, including the
// cache/CDN rules, otherwise a site allowed through a wildcard would silently
// leave through the default adapter instead of the interface the filter binds.
func (c *CompiledConfig) SelectRoute(acc *CompiledAccount, host string, addr netip.Addr) OutgoingRoute {
	if acc != nil {
		if acc.GatewayID > 0 {
			if gw := c.GatewaysByID[acc.GatewayID]; gw != nil {
				return gatewayRoute(gw)
			}
		}
		if acc.OutgoingIP != nil {
			return OutgoingRoute{BindIP: acc.OutgoingIP}
		}
		if route, ok := c.filterRouteFor(acc, host, addr); ok {
			return route
		}
		if route, ok := c.poolRoute(acc.EgressPoolID, host, addr); ok {
			return route
		}
	}
	for _, gw := range c.Gateways {
		if gw.RouteMatcher != nil && !gw.RouteMatcher.IsEmpty() &&
			(gw.RouteMatcher.Match(host) || gw.RouteMatcher.MatchAddr(addr)) {
			return gatewayRoute(gw)
		}
	}
	if c.DefaultGatewayID > 0 {
		if gw := c.GatewaysByID[c.DefaultGatewayID]; gw != nil {
			return gatewayRoute(gw)
		}
	}
	return OutgoingRoute{BindIP: c.DefaultBindIP}
}

func gatewayRoute(gw *CompiledGateway) OutgoingRoute {
	return OutgoingRoute{Gateway: gw, BindIP: gw.BindIP, InterfaceIndex: gw.InterfaceIndex, InterfaceName: gw.InterfaceName}
}

// governedBy reports whether a filter has an opinion about this destination:
// its allow/block list, its CIDR rules, or its explicit cache/CDN rules match.
func governedBy(wf *CompiledFilter, host string, addr netip.Addr) bool {
	if wf.Matcher != nil && (wf.Matcher.Match(host) || wf.Matcher.MatchAddr(addr)) {
		return true
	}
	return cacheCoversHost(wf, host) || (wf.CacheMatcher != nil && wf.CacheMatcher.MatchAddr(addr))
}

// filterRouteFor resolves the egress a linked filter binds to this destination.
// Filters are consulted in ascending id order so the outcome never depends on
// JSON array order, and a filter without any binding is skipped instead of
// ending the search.
func (c *CompiledConfig) filterRouteFor(acc *CompiledAccount, host string, addr netip.Addr) (OutgoingRoute, bool) {
	filters := c.accountFilters(acc)
	if len(filters) == 0 {
		return OutgoingRoute{}, false
	}
	ordered := make([]*CompiledFilter, len(filters))
	copy(ordered, filters)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })

	// A filter that governs the destination and carries a binding wins outright.
	for _, wf := range ordered {
		if !governedBy(wf, host, addr) {
			continue
		}
		if route, ok := c.filterBinding(wf, host, addr); ok {
			return route, true
		}
	}
	// A block-mode filter pins everything it does not deny; that is the whole
	// point of binding a blacklist to an interface.
	for _, wf := range ordered {
		if wf.Mode != "block" {
			continue
		}
		if route, ok := c.filterBinding(wf, host, addr); ok {
			return route, true
		}
	}
	return OutgoingRoute{}, false
}

// filterBinding resolves one filter's egress: gateway first, then the explicit
// interface/bind IP (the most specific choice an operator can make), then the
// pool. A filter that sets both a single interface and a pool keeps the single
// interface so an "always out of this adapter" rule can never be overridden.
func (c *CompiledConfig) filterBinding(wf *CompiledFilter, host string, addr netip.Addr) (OutgoingRoute, bool) {
	if wf.GatewayID > 0 {
		if gw := c.GatewaysByID[wf.GatewayID]; gw != nil {
			return gatewayRoute(gw), true
		}
	}
	if wf.InterfaceIndex > 0 || wf.InterfaceName != "" || wf.OutgoingIP != nil {
		return OutgoingRoute{BindIP: wf.OutgoingIP, InterfaceIndex: wf.InterfaceIndex, InterfaceName: wf.InterfaceName}, true
	}
	return c.poolRoute(wf.EgressPoolID, host, addr)
}

// poolRoute picks the responsible member of an egress pool. An unknown or
// disabled pool is not an error here: it simply does not pin anything, and the
// caller falls through to the next tier.
func (c *CompiledConfig) poolRoute(poolID int, host string, addr netip.Addr) (OutgoingRoute, bool) {
	if poolID <= 0 || c == nil {
		return OutgoingRoute{}, false
	}
	pool := c.PoolsByID[poolID]
	if pool == nil {
		return OutgoingRoute{}, false
	}
	member, ok := pool.pickMember(host, addr)
	if !ok {
		return OutgoingRoute{}, false
	}
	return member.route(), true
}

// accountFilters returns the filters linked to an account in a stable form,
// falling back to the single legacy webFilterId.
func (c *CompiledConfig) accountFilters(acc *CompiledAccount) []*CompiledFilter {
	if acc == nil {
		return nil
	}
	if len(acc.WebFilters) > 0 {
		return acc.WebFilters
	}
	if acc.WebFilterID > 0 {
		if wf, ok := c.FiltersByID[acc.WebFilterID]; ok && wf != nil {
			return []*CompiledFilter{wf}
		}
	}
	return nil
}

// SelectOutgoingIP chooses the egress IP for a request:
// 1) account.OutgoingIP if explicitly set
// 2) the assigned filter's OutgoingIP when that filter matches the destination
// 3) config.DefaultBindIP
// A filter assigned to a different account must never select this account's route.
func (c *CompiledConfig) SelectOutgoingIP(acc *CompiledAccount, host string) net.IP {
	return c.SelectOutgoingIPAddr(acc, host, netip.Addr{})
}

// SelectOutgoingIPAddr applies a filter route to either a hostname match or a
// resolved address match. The latter is required for CIDR-only filters, whose
// route cannot be selected before DNS resolution.
func (c *CompiledConfig) SelectOutgoingIPAddr(acc *CompiledAccount, host string, addr netip.Addr) net.IP {
	return c.SelectRoute(acc, host, addr).BindIP
}

// checkDestinationAddress applies policy to the numeric address supplied by
// net.Dialer.Control, after DNS resolution and immediately before connect.
//
// leased reports that the host stage allowed this destination through a
// dependent-domain lease (autoLease or an explicit cache rule). The allow side
// then accepts the address because the host was vetted a moment earlier; the
// block side, the private/reserved guard and CIDR deny rules still apply, so a
// leased name cannot be pointed at an address the operator blocked.
func (c *CompiledConfig) checkDestinationAddress(acc *CompiledAccount, host string, addr netip.Addr, leased bool) error {
	if !addr.IsValid() {
		return errBlockedDestination
	}
	addr = addr.WithZone("").Unmap()
	if !c.AllowPrivateIPs && IsPrivateOrReserved(addr) {
		return errPrivateDestination
	}
	if c.GlobalBlock.MatchAddr(addr) {
		return errGlobalBlockedAddr
	}
	if acc == nil {
		return nil
	}
	filters := acc.WebFilters
	if len(filters) == 0 && acc.WebFilterID > 0 {
		if wf, ok := c.FiltersByID[acc.WebFilterID]; ok && wf != nil {
			filters = []*CompiledFilter{wf}
		}
	}
	if len(filters) == 0 {
		return nil
	}
	// Mirror the host-stage composition: block-mode filters deny their own
	// matches, allow-mode filters are an exhaustive whitelist, route-only filters
	// carry no policy at all.
	hasAllow := false
	for _, wf := range filters {
		if wf.Mode == "allow" {
			hasAllow = true
			break
		}
	}
	allowed := false
	enforced := false
	for _, wf := range filters {
		// Blocked addresses deny in every mode, including route-only filters, so
		// the numeric-address check matches the host check in CheckHostClient.
		if wf.BlockMatcher != nil && wf.BlockMatcher.MatchAddr(addr) {
			return errFilterBlockedAddr
		}
		// Route-only filters select an egress and never affect allow policy.
		if wf.Mode == "route" {
			continue
		}
		enforced = true
		if wf.Mode == "block" {
			if wf.Matcher.Match(host) || wf.Matcher.MatchAddr(addr) {
				return errFilterBlockedAddr
			}
			// A block filter only permits the destination when the account has no
			// whitelist to satisfy; otherwise the allow filters decide.
			if !hasAllow {
				allowed = true
			}
		} else if wf.Mode == "allow" {
			if wf.Matcher.Match(host) || wf.Matcher.MatchAddr(addr) {
				allowed = true
			} else if cacheCoversHost(wf, host) {
				// The host falls inside the operator's explicit cache/CDN rules and
				// the host stage already required a live session lease for it, so the
				// numeric address is not the thing being judged here.
				allowed = true
			} else if leased && wf.AutoLease {
				// The host stage let this name through on a dependent-domain lease:
				// either an explicit cache rule, or a host learnt during the discovery
				// burst a primary-domain match opened (Google Images pulls its
				// thumbnails from *.gstatic.com). A bare wf.AutoLease still does not
				// permit anything here; the caller only sets leased after the host
				// stage returned cache_lease, so an "allow selected sites only"
				// whitelist keeps denying unlisted hosts. Blocked addresses above are
				// still enforced.
				allowed = true
			}
		}
	}
	if !enforced {
		return nil
	}
	if !allowed {
		return errFilterNotAllowedAddr
	}
	return nil
}

// Special-use ranges that are not safe proxy destinations. netip's IsPrivate
// covers RFC1918/ULA, but not CGNAT, benchmarking, documentation, discard, or
// several transition/site-local IPv6 ranges.
var specialUsePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT / shared address space
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),  // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),  // reserved, including broadcast
	netip.MustParsePrefix("::/96"),        // IPv4-compatible / deprecated
	netip.MustParsePrefix("64:ff9b::/96"), // well-known NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),  // discard-only
	netip.MustParsePrefix("5f00::/16"), // segment routing SIDs
	netip.MustParsePrefix("2001::/23"), // IETF protocol assignments
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4
	netip.MustParsePrefix("3fff::/20"), // documentation
	netip.MustParsePrefix("fec0::/10"), // deprecated site-local
}

// IsPrivateOrReserved reports whether an IP is loopback, private (RFC1918/ULA),
// link-local, multicast, unspecified, or in another non-public special-use range.
func IsPrivateOrReserved(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.WithZone("").Unmap()
	if a.IsLoopback() ||
		a.IsPrivate() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() ||
		a.IsUnspecified() {
		return true
	}
	for _, pfx := range specialUsePrefixes {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

// --- PBKDF2-HMAC-SHA256 (zero external deps, compatible with Node crypto.pbkdf2Sync) ---
// Format: pbkdf2$sha256$<iterations>$<saltHex>$<derivedHex>

func VerifyPasswordHash(stored, password string, cache *authCache, username string) bool {
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return false
	}
	if cache != nil {
		if ok, hit := cache.check(username, stored, password); hit {
			return ok
		}
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
		return false
	}
	iters, err := strconv.Atoi(parts[2])
	if err != nil || iters < 10000 || iters > 2000000 {
		return false
	}
	salt, err := hex.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := hex.DecodeString(parts[4])
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	derived := pbkdf2SHA256([]byte(password), salt, iters, len(expected))
	ok := subtle.ConstantTimeCompare(derived, expected) == 1
	if cache != nil && ok {
		cache.store(username, stored, password)
	}
	return ok
}

const (
	dummyPassword       = "ATProxy-dummy-password-not-a-secret"
	authFailureLimit    = 5
	authFailureWindow   = time.Minute
	authLockoutDuration = time.Minute
	maxAuthThrottleIPs  = 4096
)

// The dummy hash has the panel's normal PBKDF2 cost (600k iterations, matching
// panel/lib/engine.js PBKDF2_ITERATIONS) so unknown-user and wrong-password
// paths stay timing-indistinguishable. Generated once at startup and never
// associated with a real account or cached as a success.
var dummyPasswordHash = func() string {
	salt := []byte("ATProxyDummySalt") // exactly 16 bytes
	derived := pbkdf2SHA256([]byte(dummyPassword), salt, 600000, sha256.Size)
	return fmt.Sprintf("pbkdf2$sha256$600000$%s$%s", hex.EncodeToString(salt), hex.EncodeToString(derived))
}()

type authFailureBucket struct {
	windowStart  time.Time
	failures     int
	inFlight     int
	blockedUntil time.Time
}

type authReservation struct {
	throttler *authThrottler
	key       netip.Addr
	bucket    *authFailureBucket
}

type authThrottler struct {
	mu      sync.Mutex
	buckets map[netip.Addr]*authFailureBucket
}

func newAuthThrottler() *authThrottler {
	return &authThrottler{buckets: make(map[netip.Addr]*authFailureBucket)}
}

func authThrottleKey(ip netip.Addr) netip.Addr {
	if !ip.IsValid() {
		return netip.Addr{}
	}
	return ip.WithZone("").Unmap()
}

// reserve accounts for in-flight attempts atomically. Without this, many
// concurrent guesses from one IP can all pass the check before any failure is
// recorded, defeating the per-IP lockout.
func (t *authThrottler) reserve(ip netip.Addr) (*authReservation, bool, time.Duration) {
	if t == nil {
		return nil, true, 0
	}
	now := time.Now()
	key := authThrottleKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buckets[key]
	if b == nil {
		if len(t.buckets) >= maxAuthThrottleIPs {
			var oldest netip.Addr
			var oldestAt time.Time
			for candidate, bucket := range t.buckets {
				if oldestAt.IsZero() || bucket.windowStart.Before(oldestAt) {
					oldest, oldestAt = candidate, bucket.windowStart
				}
			}
			delete(t.buckets, oldest)
		}
		b = &authFailureBucket{windowStart: now}
		t.buckets[key] = b
	}
	if b.blockedUntil.After(now) {
		return nil, false, b.blockedUntil.Sub(now)
	}
	if now.Sub(b.windowStart) >= authFailureWindow {
		b.windowStart = now
		b.failures = 0
		b.blockedUntil = time.Time{}
	}
	if b.failures+b.inFlight >= authFailureLimit {
		b.blockedUntil = now.Add(authLockoutDuration)
		return nil, false, authLockoutDuration
	}
	b.inFlight++
	return &authReservation{throttler: t, key: key, bucket: b}, true, 0
}

func (r *authReservation) finish(success bool) {
	if r == nil || r.throttler == nil || r.bucket == nil {
		return
	}
	t := r.throttler
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.bucket.inFlight > 0 {
		r.bucket.inFlight--
	}
	// A bounded-map eviction may have removed this bucket while verification was
	// in flight. Its reservation is still released, but it is not reinserted.
	if t.buckets[r.key] != r.bucket {
		return
	}
	if success {
		r.bucket.failures = 0
		r.bucket.blockedUntil = time.Time{}
	} else {
		if now.Sub(r.bucket.windowStart) >= authFailureWindow {
			r.bucket.windowStart = now
			r.bucket.failures = 0
		}
		r.bucket.failures++
		if r.bucket.failures >= authFailureLimit {
			r.bucket.blockedUntil = now.Add(authLockoutDuration)
		}
	}
	if r.bucket.inFlight == 0 && r.bucket.failures == 0 {
		delete(t.buckets, r.key)
	}
}

func (r *authReservation) cancel() {
	if r == nil || r.throttler == nil || r.bucket == nil {
		return
	}
	t := r.throttler
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.bucket.inFlight > 0 {
		r.bucket.inFlight--
	}
	if t.buckets[r.key] == r.bucket && r.bucket.inFlight == 0 && r.bucket.failures == 0 {
		delete(t.buckets, r.key)
	}
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2 with HMAC-SHA256 using Go stdlib only.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	const hashLen = sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockBuf [4]byte
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf := hmac.New(sha256.New, password)
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf.Write(blockBuf[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// authCache avoids re-running PBKDF2 on every HTTP request from an authenticated client.
// Only caches successful proofs using a SHA-256 commitment (never stores plaintext password).
type authCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	maxSize int
	entries map[[32]byte]time.Time
}

func newAuthCache(ttl time.Duration, maxSize int) *authCache {
	return &authCache{
		ttl:     ttl,
		maxSize: maxSize,
		entries: make(map[[32]byte]time.Time),
	}
}

func authCacheKey(username, stored, password string) [32]byte {
	h := sha256.New()
	h.Write([]byte(username))
	h.Write([]byte{0})
	h.Write([]byte(stored))
	h.Write([]byte{0})
	h.Write([]byte(password))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (c *authCache) check(username, stored, password string) (bool, bool) {
	key := authCacheKey(username, stored, password)
	c.mu.RLock()
	exp, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return false, false
	}
	if time.Now().After(exp) {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
		return false, false
	}
	return true, true
}

func (c *authCache) store(username, stored, password string) {
	key := authCacheKey(username, stored, password)
	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		now := time.Now()
		for k, exp := range c.entries {
			if now.After(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxSize {
			c.entries = make(map[[32]byte]time.Time)
		}
	}
	c.entries[key] = time.Now().Add(c.ttl)
	c.mu.Unlock()
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return addr.WithZone("").Unmap()
}

var (
	errBlockedDestination   = errors.New("destination blocked by policy")
	errPrivateDestination   = fmt.Errorf("%w: private_ip_blocked", errBlockedDestination)
	errGlobalBlockedAddr    = fmt.Errorf("%w: global_block", errBlockedDestination)
	errFilterBlockedAddr    = fmt.Errorf("%w: filter_blocked", errBlockedDestination)
	errFilterNotAllowedAddr = fmt.Errorf("%w: filter_not_allowed", errBlockedDestination)
	// ErrRestartRequired tells the admin API that the validated snapshot cannot
	// be applied to the running listeners and must trigger a process restart.
	ErrRestartRequired = errors.New("listener or admin address changes require an engine restart")
	ErrStaleConfig     = errors.New("configuration version is not newer than the active version")
)

func classifyDestinationReason(err error) string {
	switch {
	case errors.Is(err, errPrivateDestination):
		return "private_ip_blocked"
	case errors.Is(err, errGlobalBlockedAddr):
		return "global_block"
	case errors.Is(err, errFilterNotAllowedAddr):
		return "filter_not_allowed"
	case errors.Is(err, errFilterBlockedAddr):
		return "filter_blocked"
	default:
		return "destination_blocked"
	}
}
