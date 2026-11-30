package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// errEgressUnreachable is returned when an egress interface the operator pinned
// a destination to cannot carry that destination. In standalone mode the engine
// never edits the system routing table, so a bound adapter may legitimately
// have no route for a given address (a split-tunnel VPN that only carries a
// couple of subnets, for example). The request is then dropped with this reason
// instead of silently escaping through another adapter, which would defeat both
// the interface binding and the block policy.
var errEgressUnreachable = errors.New("bound egress interface cannot reach the destination")

// egressDialFailure decorates a connect error with the egress context when the
// route was pinned and the failure looks like a missing route rather than a
// remote refusal. A bare 502 "dial_failed" tells the operator nothing; this
// makes the reason actionable ("interface 11 has no route for 142.250.72.78").
func egressDialFailure(cfg *CompiledConfig, route OutgoingRoute, addr string, err error) error {
	if err == nil || !route.Pinned() || !looksUnreachable(err) {
		return err
	}
	what := "bound interface"
	switch {
	case route.InterfaceIndex > 0 && route.BindIP != nil:
		what = fmt.Sprintf("interface %d via %s", route.InterfaceIndex, route.BindIP)
	case route.InterfaceIndex > 0:
		what = fmt.Sprintf("interface %d", route.InterfaceIndex)
	case route.BindIP != nil:
		what = fmt.Sprintf("source %s", route.BindIP)
	}
	routeMode := "off"
	if cfg != nil && cfg.ManageRoutes {
		routeMode = "auto"
	}
	return fmt.Errorf("%w: %s has no route to %s (engine route management is %s; a pinned egress is never rerouted through another adapter)",
		errEgressUnreachable, what, addr, routeMode)
}

// looksUnreachable reports whether err is the shape of "this adapter has no way
// to reach that address". Both the numeric Winsock/POSIX codes and the rendered
// messages are checked because Go surfaces these differently per platform.
func looksUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch int(errno) {
		case 10051, // WSAENETUNREACH
			10065, // WSAEHOSTUNREACH
			10049, // WSAEADDRNOTAVAIL (the bind address is not on this adapter)
			113,   // EHOSTUNREACH
			101,   // ENETUNREACH
			99:    // EADDRNOTAVAIL
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"unreachable",
		"no route to host",
		"network is down",
		"cannot assign requested address",
		"address not available",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// dialFailureReason maps a dial error onto the short token stored in the
// activity log so the portal can explain why a connection did not happen.
func dialFailureReason(err error) string {
	if errors.Is(err, errEgressUnreachable) {
		return "egress_unreachable"
	}
	return "dial_failed"
}

// dialFailureMessage turns a dial error into the short client-facing reason.
func dialFailureMessage(err error) string {
	if errors.Is(err, errEgressUnreachable) {
		return "Blocked: the bound interface has no route to this destination"
	}
	return "Upstream dial failed"
}

// directFallbackAllowed decides whether a gateway marked failoverDirect may
// retry a destination on the default egress after the upstream failed. A pinned
// route is absolute: falling back would move traffic onto an interface the
// operator did not authorize for that site.
func directFallbackAllowed(route OutgoingRoute) bool {
	return !route.Pinned()
}
