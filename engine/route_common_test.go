package main

import "testing"

func TestUsableNextHop(t *testing.T) {
	cases := []struct {
		name string
		ip   uint32
		want bool
	}{
		{"unspecified", 0, false},
		{"broadcast", 0xFFFFFFFF, false},
		{"loopback", 0x7F000001, false},
		{"multicast", 0xE0000001, false},
		{"vpn peer", 0x07000001, true},    // 7.0.0.1
		{"lan gateway", 0xC0A80A64, true}, // 192.168.10.100
	}
	for _, tc := range cases {
		if got := usableNextHop(tc.ip); got != tc.want {
			t.Fatalf("%s: usableNextHop(%#x) = %v, want %v", tc.name, tc.ip, got, tc.want)
		}
	}
}

func TestPickNextHop(t *testing.T) {
	vpnPeer := uint32(0x07000001) // 7.0.0.1
	lanGW := uint32(0xC0A80A64)   // 192.168.10.100

	// A VPN interface with no default route exposes its peer only through a
	// split-tunnel route, which must still be discoverable.
	splitTunnel := []routeEntry{
		{IfIndex: 11, Dest: 0xD8183900, Mask: 0xFFFFFF00, NextHop: vpnPeer, Indirect: true},
		{IfIndex: 11, Dest: 0x07000000, Mask: 0xFFFFFF00, NextHop: 0},
	}
	if got, ok := pickNextHop(splitTunnel, 11); !ok || got != vpnPeer {
		t.Fatalf("pickNextHop(split tunnel) = %#x, %v; want %#x, true", got, ok, vpnPeer)
	}

	// Regression: on-link routes report the interface's own address as their
	// next-hop, which must never be used as a gateway; only the indirect route's
	// peer address is a valid gateway.
	ownIP := uint32(0x07000065) // 7.0.0.101, the adapter's own address
	realTable := []routeEntry{
		{IfIndex: 11, Dest: 0, Mask: 0, NextHop: ownIP, Indirect: false},
		{IfIndex: 11, Dest: 0x07000000, Mask: 0xFFFFFF00, NextHop: ownIP, Indirect: false},
		{IfIndex: 11, Dest: 0x07000065, Mask: 0xFFFFFFFF, NextHop: ownIP, Indirect: false},
		{IfIndex: 11, Dest: 0xD8183900, Mask: 0xFFFFFF00, NextHop: vpnPeer, Indirect: true},
	}
	if got, ok := pickNextHop(realTable, 11); !ok || got != vpnPeer {
		t.Fatalf("pickNextHop(on-link own address) = %#x, %v; want %#x, true", got, ok, vpnPeer)
	}

	// An existing default route's gateway takes precedence over other routes.
	withDefault := []routeEntry{
		{IfIndex: 13, Dest: 0x01010101, Mask: 0xFFFFFFFF, NextHop: 0x08080808, Indirect: true},
		{IfIndex: 13, Dest: 0, Mask: 0, NextHop: lanGW, Indirect: true},
	}
	if got, ok := pickNextHop(withDefault, 13); !ok || got != lanGW {
		t.Fatalf("pickNextHop(default) = %#x, %v; want %#x, true", got, ok, lanGW)
	}

	// Only on-link routes: nothing usable.
	onLink := []routeEntry{{IfIndex: 13, Dest: 0xC0A80A00, Mask: 0xFFFFFF00, NextHop: 0}}
	if _, ok := pickNextHop(onLink, 13); ok {
		t.Fatalf("pickNextHop(on-link) unexpectedly returned a gateway")
	}

	if _, ok := pickNextHop(nil, 11); ok {
		t.Fatalf("pickNextHop(empty) unexpectedly returned a gateway")
	}
}

func TestHasDefaultRoute(t *testing.T) {
	entries := []routeEntry{
		{IfIndex: 11, Dest: 0xD8183900, Mask: 0xFFFFFF00},
		{IfIndex: 13, Dest: 0, Mask: 0},
	}
	if !hasDefaultRoute(entries, 13) {
		t.Fatalf("expected a default route on interface 13")
	}
	if hasDefaultRoute(entries, 11) {
		t.Fatalf("did not expect a default route on interface 11")
	}
}

func TestEgressInterfaceIndexes(t *testing.T) {
	cfg := &CompiledConfig{
		Gateways: []*CompiledGateway{
			{ID: 1, Enabled: true, InterfaceIndex: 11},
			{ID: 2, Enabled: false, InterfaceIndex: 99},
			{ID: 3, Enabled: true, InterfaceIndex: 0},
		},
		FiltersByID: map[int]*CompiledFilter{
			1: {ID: 1, InterfaceIndex: 13},
			2: {ID: 2, InterfaceIndex: 11},
			3: {ID: 3, InterfaceIndex: 0},
		},
	}
	got := egressInterfaceIndexes(cfg)
	want := []int{11, 13}
	if len(got) != len(want) {
		t.Fatalf("egressInterfaceIndexes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("egressInterfaceIndexes = %v, want %v", got, want)
		}
	}
	if egressInterfaceIndexes(nil) != nil {
		t.Fatalf("egressInterfaceIndexes(nil) should be nil")
	}
}
