package portscan

import (
	"errors"
	"sync/atomic"
	"time"

	"redborder-scanner/internal/netutil"
)

// ErrSYNUnavailable indicates that raw TCP SYN scanning cannot be used
// (e.g. insufficient privileges, unsupported socket, loopback or zoned target).
var ErrSYNUnavailable = errors.New("raw TCP SYN scan unavailable")

// SYNOptions configures a stateless batch raw TCP SYN sweep.
type SYNOptions struct {
	Limiter     *netutil.Limiter     // global rate limiter, may be nil
	HostLimiter *netutil.HostLimiter // per-host rate limiter, may be nil
	WaitAfter   time.Duration        // wait after last SYN for late replies; default 600ms
	Probed      *atomic.Int64        // incremented once per SYN sent, may be nil
}

// SYNPingResult describes how a host answered a raw TCP SYN discovery probe.
type SYNPingResult struct {
	OpenPort int           // non-zero if a SYN-ACK was received
	RSTPort  int           // non-zero if a cookie-verified RST+ACK was received
	RTT      time.Duration // measured round trip time from SYN send to reply
}
