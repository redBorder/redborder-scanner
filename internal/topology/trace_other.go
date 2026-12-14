//go:build !linux

package topology

import (
	"context"
	"net/netip"

	"redborder-scanner/internal/report"
)

// Trace needs Linux raw sockets.
func Trace(_ context.Context, _ []netip.Addr, _ map[netip.Addr]netip.Addr, _ TraceOptions) (map[netip.Addr]*report.Trace, error) {
	return nil, ErrUnavailable
}
