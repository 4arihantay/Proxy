package main

import (
	"net"
	"sort"
)

// managedRouteMetric is the route metric applied to the default routes the
// engine installs for egress interfaces. It is deliberately very high so the
// managed route is never chosen as the system-wide default (which would break
// normal internet access); it only becomes usable when a socket is pinned to
// the interface with IP_UNICAST_IF.
const managedRouteMetric = 9000

// routeEntry is a platform-neutral view of one IPv4 forwarding table entry.
// Addresses are kept in host byte order so they can be rendered or compared
// directly; Indirect marks entries that carry a real gateway address rather
// than the interface's own address (on-link routes).
type routeEntry struct {
	IfIndex  int
	Dest     uint32
	Mask     uint32
	NextHop  uint32
	Indirect bool
}

// u32ToIP renders a host-order IPv4 value as a net.IP.
func u32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// usableNextHop reports whether an address can serve as a routing gateway.
// Unspecified, loopback, limited-broadcast and multicast addresses cannot.
func usableNextHop(ip uint32) bool {
	if ip == 0 || ip == 0xFFFFFFFF {
		return false
	}
	if ip&0xFF000000 == 0x7F000000 { // 127.0.0.0/8
		return false
	}
	if ip&0xF0000000 == 0xE0000000 { // 224.0.0.0/4
		return false
	}
	return true
}

// hasDefaultRoute reports whether the interface already carries a default route.
func hasDefaultRoute(entries []routeEntry, ifIndex int) bool {
	for _, e := range entries {
		if e.IfIndex == ifIndex && e.Dest == 0 && e.Mask == 0 {
			return true
		}
	}
	return false
}

// pickNextHop finds a gateway for ifIndex that the engine can use when adding a
// default route. Only INDIRECT entries are considered: on-link/local routes
// (for example a VPN adapter's own /32 and subnet routes) report the
// interface's own address as their next-hop, which is not a usable gateway.
// An existing default route's gateway is preferred; otherwise the gateway of
// any indirect route on the interface is used, which is often the only place a
// VPN client's peer address is visible.
func pickNextHop(entries []routeEntry, ifIndex int) (uint32, bool) {
	for _, e := range entries {
		if e.IfIndex == ifIndex && e.Dest == 0 && e.Mask == 0 && e.Indirect && usableNextHop(e.NextHop) {
			return e.NextHop, true
		}
	}
	for _, e := range entries {
		if e.IfIndex == ifIndex && e.Indirect && usableNextHop(e.NextHop) {
			return e.NextHop, true
		}
	}
	return 0, false
}

// apply reconciles the forwarding table with the compiled configuration.
//
// With routeManagement "auto" the engine keeps a high-metric default route on
// every egress interface so a pinned socket can actually resolve. With the
// default "off" the engine never writes a route and actively removes anything it
// created earlier, which is what makes the app safe to run beside a routing
// setup the operator owns.
func (m *routeManager) apply(cfg *CompiledConfig) {
	if m == nil {
		return
	}
	if cfg != nil && cfg.ManageRoutes {
		m.sync(egressInterfaceIndexes(cfg))
		return
	}
	m.purgeLeftovers()
}

// egressInterfaceIndexes lists every interface index referenced as an egress
// point by the compiled configuration (enabled gateways and web filters).
func egressInterfaceIndexes(cfg *CompiledConfig) []int {
	if cfg == nil {
		return nil
	}
	seen := make(map[int]struct{})
	for _, gw := range cfg.Gateways {
		if gw != nil && gw.Enabled && gw.InterfaceIndex > 0 {
			seen[gw.InterfaceIndex] = struct{}{}
		}
	}
	for _, f := range cfg.FiltersByID {
		if f != nil && f.InterfaceIndex > 0 {
			seen[f.InterfaceIndex] = struct{}{}
		}
	}
	// Pool members are egress points too, including the ones reached only through
	// a pool bound to a filter or account.
	for _, id := range cfg.poolReferencedByPolicy() {
		for _, m := range cfg.PoolsByID[id].Members {
			if m.InterfaceIndex > 0 {
				seen[m.InterfaceIndex] = struct{}{}
			}
		}
	}
	out := make([]int, 0, len(seen))
	for idx := range seen {
		out = append(out, idx)
	}
	sort.Ints(out)
	return out
}

// poolReferencedByPolicy lists the enabled egress pools any filter or account
// binds, so route reconciliation covers them.
func (c *CompiledConfig) poolReferencedByPolicy() []int {
	if c == nil {
		return nil
	}
	seen := make(map[int]struct{})
	for _, f := range c.FiltersByID {
		if f != nil && f.EgressPoolID > 0 {
			seen[f.EgressPoolID] = struct{}{}
		}
	}
	for _, a := range c.Accounts {
		if a != nil && a.EgressPoolID > 0 {
			seen[a.EgressPoolID] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for id := range seen {
		if _, ok := c.PoolsByID[id]; ok {
			out = append(out, id)
		}
	}
	sort.Ints(out)
	return out
}
