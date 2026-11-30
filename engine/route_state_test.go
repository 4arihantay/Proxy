//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The engine may only remove default routes it recorded. A VPN client's own
// default route has the same shape (NETMGMT protocol, round metric, 0.0.0.0/0),
// so ownership must come from the state file, never from the row's appearance.
func TestRouteStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "engine.config.json")
	m := newRouteManager(configPath)
	hop, err := addrToRowField("7.0.0.1")
	if err != nil {
		t.Fatalf("addrToRowField: %v", err)
	}
	m.owned[11] = mibIPForwardRow{
		ForwardDest:    0,
		ForwardMask:    0,
		ForwardNextHop: hop,
		ForwardIfIndex: 11,
		ForwardType:    mibIprTypeIndirect,
		ForwardProto:   mibIpprotoNetmgmt,
		ForwardMetric1: managedRouteMetric,
	}
	m.saveState()

	if _, err := os.Stat(filepath.Join(dir, "engine.routes.json")); err != nil {
		t.Fatalf("state file was not written: %v", err)
	}

	reloaded := newRouteManager(configPath)
	row, ok := reloaded.owned[11]
	if !ok {
		t.Fatalf("recorded route was not restored, owned=%v", reloaded.owned)
	}
	if row.ForwardIfIndex != 11 || row.ForwardMetric1 != managedRouteMetric {
		t.Fatalf("restored row has wrong identity: %+v", row)
	}
	if got := rowFieldToAddr(row.ForwardNextHop); got != "7.0.0.1" {
		t.Fatalf("restored next hop = %q, want 7.0.0.1", got)
	}
}

func TestRouteStateIgnoresForeignRows(t *testing.T) {
	dir := t.TempDir()
	m := newRouteManager(filepath.Join(dir, "engine.config.json"))
	if len(m.owned) != 0 {
		t.Fatalf("a fresh state must own nothing, got %d rows", len(m.owned))
	}

	vpnHop, err := addrToRowField("7.0.0.1")
	if err != nil {
		t.Fatalf("addrToRowField: %v", err)
	}
	vpnRow := mibIPForwardRow{
		ForwardNextHop: vpnHop,
		ForwardIfIndex: 11,
		ForwardType:    mibIprTypeIndirect,
		ForwardProto:   mibIpprotoNetmgmt,
		ForwardMetric1: managedRouteMetric,
	}
	if _, ok := liveForwardRow([]mibIPForwardRow{vpnRow}, vpnRow); !ok {
		t.Fatal("an identical row must match")
	}

	// Same interface, same protocol, same metric: a different gateway. This is a
	// different route and must never be treated as the engine's.
	otherHop, err := addrToRowField("7.0.0.2")
	if err != nil {
		t.Fatalf("addrToRowField: %v", err)
	}
	other := vpnRow
	other.ForwardNextHop = otherHop
	if _, ok := liveForwardRow([]mibIPForwardRow{other}, vpnRow); ok {
		t.Fatal("a route with a different gateway must not be considered owned")
	}

	// A recorded route that is gone from the table must not be deleted blindly.
	if _, ok := liveForwardRow(nil, vpnRow); ok {
		t.Fatal("a missing row cannot match")
	}
}
