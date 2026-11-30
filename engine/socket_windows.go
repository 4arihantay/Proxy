//go:build windows

package main

import (
	"math/bits"
	"syscall"
)

const (
	ipProtoIP     = 0
	ipProtoIPv6   = 41
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// bindSocketInterface pins an outbound Windows socket to a specific network
// adapter interface index using IP_UNICAST_IF / IPV6_UNICAST_IF so multi-WAN
// routing uses that adapter's gateway even when another default route has a
// lower OS metric.
func bindSocketInterface(network string, rawConn syscall.RawConn, interfaceIndex int) error {
	if interfaceIndex <= 0 || rawConn == nil {
		return nil
	}
	var sockErr error
	err := rawConn.Control(func(fd uintptr) {
		handle := syscall.Handle(fd)
		if network == "tcp6" {
			sockErr = syscall.SetsockoptInt(handle, ipProtoIPv6, ipv6UnicastIf, interfaceIndex)
			return
		}
		// Winsock IP_UNICAST_IF (IPv4) requires the interface index in network
		// byte order inside the 4-byte option buffer.
		netOrder := int(int32(bits.ReverseBytes32(uint32(interfaceIndex))))
		sockErr = syscall.SetsockoptInt(handle, ipProtoIP, ipUnicastIf, netOrder)
	})
	if err != nil {
		return err
	}
	return sockErr
}
