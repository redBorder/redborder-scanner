// Package ports holds the port lists the policies refer to and the parser of
// custom port specifications ("22,80,8000-8100").
package ports

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Common is a curated list of TCP ports where services worth assessing
// usually listen: remote administration, web, mail, file sharing, databases,
// directory, virtualization, monitoring and industrial (OT) protocols.
var Common = []int{
	// remote access / administration
	21, 22, 23, 69, 111, 135, 139, 177, 445, 512, 513, 514, 593, 623, 873, 902, 903,
	1494, 2049, 2222, 3389, 5800, 5900, 5901, 5902, 5985, 5986, 6000, 8291, 10000,
	// web and application servers
	80, 81, 88, 443, 591, 593, 832, 981, 1080, 1311, 2082, 2083, 2086, 2087, 2095, 2096,
	2480, 3000, 3128, 3333, 4243, 4443, 4567, 4711, 4712, 4993, 5000, 5104, 5108,
	5280, 5281, 5601, 5800, 6543, 7000, 7001, 7002, 7396, 7474, 8000, 8001, 8008,
	8009, 8014, 8042, 8060, 8069, 8080, 8081, 8083, 8088, 8090, 8091, 8095, 8118,
	8123, 8172, 8181, 8222, 8243, 8280, 8281, 8333, 8337, 8443, 8500, 8530, 8531,
	8834, 8880, 8888, 8983, 9000, 9001, 9043, 9060, 9080, 9090, 9091, 9200, 9443,
	9502, 9800, 9981, 10443, 12443, 16080, 18091, 18092, 20720, 28017,
	// mail
	25, 110, 143, 465, 587, 993, 995, 2525,
	// directory / auth
	53, 88, 389, 464, 636, 1812, 3268, 3269,
	// databases and caches
	1433, 1434, 1521, 1830, 2375, 2376, 2379, 3050, 3306, 3351, 5432, 5672, 5984,
	6379, 7199, 7474, 8086, 9042, 9092, 9160, 9300, 11211, 15672, 27017, 27018, 50000,
	// infrastructure / monitoring / virtualization
	161, 179, 199, 427, 443, 500, 1723, 1900, 2000, 2001, 4786, 5060, 5061, 5666,
	6443, 7547, 8728, 8729, 9100, 9101, 9102, 9103, 10050, 10051, 10250, 10255,
	// industrial / building automation
	102, 502, 789, 1089, 1090, 1091, 1911, 1962, 2222, 2404, 2455, 4000, 4840, 4911,
	5006, 5007, 5094, 9600, 18245, 18246, 20000, 20547, 34962, 34963, 34964, 44818,
	47808, 55000, 55003,
}

// DiscoveryTCP are the ports used to tell whether a host is up when ICMP is
// filtered: a SYN-ACK or a RST from any of them proves the host exists.
var DiscoveryTCP = []int{80, 443, 22, 445, 3389, 139, 135, 21, 23, 25, 53, 8080, 8443, 5900, 161, 502, 102, 3306, 9100}

// UDP ports the engine has protocol probes for.
var UDP = []int{53, 123, 161, 1900, 5353, 11211, 47808}

func uniqSorted(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, p := range in {
		if p > 0 && p < 65536 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// CommonSorted returns the common list without duplicates.
func CommonSorted() []int { return uniqSorted(Common) }

// WellKnown returns 1-1024 plus the common list.
func WellKnown() []int {
	out := make([]int, 0, 1024+len(Common))
	for p := 1; p <= 1024; p++ {
		out = append(out, p)
	}
	return uniqSorted(append(out, Common...))
}

// All returns 1-65535.
func All() []int {
	out := make([]int, 65535)
	for i := range out {
		out[i] = i + 1
	}
	return out
}

// Parse parses "22,80,8000-8100". Spaces are ignored.
func Parse(spec string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(strings.ReplaceAll(spec, " ", ""), ",") {
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := a; p <= b; p++ {
				out = append(out, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty port list")
	}
	return uniqSorted(out), nil
}
