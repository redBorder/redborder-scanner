package netutil

import (
	"os"
	"strconv"
	"strings"
)

const (
	conntrackMaxPath                = "/proc/sys/net/netfilter/nf_conntrack_max"
	conntrackSynSentTimeoutPath     = "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_sent"
	conntrackDefaultSynSentTimeoutS = 120
	conntrackHeadroomPct            = 60
	conntrackMinSafePPS             = 50
)

// ConntrackSafeRate returns a conservative packets-per-second ceiling based on
// the local Linux host's nf_conntrack_max and nf_conntrack_tcp_timeout_syn_sent
// sysctls (targeting at most 60% steady-state table utilization). It returns
// ok=false when conntrack sysctls are unavailable (e.g. conntrack disabled or
// non-Linux).
func ConntrackSafeRate() (safePPS, maxEntries, synTimeoutS int, ok bool) {
	return conntrackSafeRateFrom(conntrackMaxPath, conntrackSynSentTimeoutPath)
}

func conntrackSafeRateFrom(maxPath, synTimeoutPath string) (safePPS, maxEntries, synTimeoutS int, ok bool) {
	maxEntries, ok = readPositiveIntFile(maxPath)
	if !ok {
		return 0, 0, 0, false
	}
	synTimeoutS, ok = readPositiveIntFile(synTimeoutPath)
	if !ok {
		synTimeoutS = conntrackDefaultSynSentTimeoutS
	}
	safePPS = (maxEntries * conntrackHeadroomPct / 100) / synTimeoutS
	if safePPS < conntrackMinSafePPS {
		safePPS = conntrackMinSafePPS
	}
	return safePPS, maxEntries, synTimeoutS, true
}

func readPositiveIntFile(path string) (int, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
