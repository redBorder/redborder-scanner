//go:build !linux

package portscan

import (
	"context"
	"net/netip"
)

// SYNSweep is only supported on Linux; non-Linux platforms return
// ErrSYNUnavailable so callers fall back to TCPAdaptive.
func SYNSweep(_ context.Context, hosts []netip.Addr, ports []int, _ SYNOptions) (map[netip.Addr][]int, error) {
	if len(hosts) == 0 || len(ports) == 0 {
		return map[netip.Addr][]int{}, nil
	}
	return nil, ErrSYNUnavailable
}

// SYNPing is only supported on Linux; non-Linux platforms return
// ErrSYNUnavailable so callers fall back to tcpPing.
func SYNPing(_ context.Context, hosts []netip.Addr, ports []int, _ SYNOptions) (map[netip.Addr]SYNPingResult, error) {
	if len(hosts) == 0 || len(ports) == 0 {
		return map[netip.Addr]SYNPingResult{}, nil
	}
	return nil, ErrSYNUnavailable
}
