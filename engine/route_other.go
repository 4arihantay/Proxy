//go:build !windows

package main

// routeManager is a no-op on platforms other than Windows; there is nothing to
// reconcile because egress interface selection is handled by the OS routing
// layer (for example source-based routing with ip rule on Linux).
type routeManager struct{}

func newRouteManager(_ string) *routeManager { return &routeManager{} }

func (m *routeManager) sync(_ []int) {}

func (m *routeManager) clear() {}

func (m *routeManager) purgeLeftovers() {}
