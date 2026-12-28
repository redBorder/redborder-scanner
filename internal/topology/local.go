package topology

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Network is what the scanner machine knows about its networks.
type Network struct {
	Interfaces []Interface
	Routes     []Route
}

// Interface is an up, non loopback interface.
type Interface struct {
	Name     string
	MAC      string
	Prefixes []netip.Prefix // address/prefix length, e.g. 192.168.1.10/24
}

// Route is a routing table entry.
type Route struct {
	Dst       netip.Prefix
	Gateway   netip.Addr // invalid: directly connected
	Interface string
	Metric    int
}

// Route flags of /proc/net/route and /proc/net/ipv6_route.
const (
	rtfUp      = 0x0001
	rtfGateway = 0x0002
	rtfReject  = 0x0200
)

// Variables for the tests.
var (
	procNet      = "/proc/net"
	interfacesFn = net.Interfaces
)

// LocalNetwork reads the interfaces and the main routing table (IPv4 and
// IPv6) of this machine. Missing information is left out.
func LocalNetwork() Network {
	var nw Network
	if ifaces, err := interfacesFn(); err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			i := Interface{Name: ifc.Name, MAC: ifc.HardwareAddr.String()}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if p, ok := ipNetPrefix(a); ok {
					i.Prefixes = append(i.Prefixes, p)
				}
			}
			if len(i.Prefixes) > 0 {
				nw.Interfaces = append(nw.Interfaces, i)
			}
		}
	}
	if f, err := os.Open(filepath.Join(procNet, "route")); err == nil {
		nw.Routes = append(nw.Routes, parseRoutes4(f)...)
		f.Close()
	}
	if f, err := os.Open(filepath.Join(procNet, "ipv6_route")); err == nil {
		nw.Routes = append(nw.Routes, parseRoutes6(f)...)
		f.Close()
	}
	return nw
}

func ipNetPrefix(a net.Addr) (netip.Prefix, bool) {
	ipn, ok := a.(*net.IPNet)
	if !ok {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(ipn.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	ones, total := ipn.Mask.Size()
	if total == 0 {
		return netip.Prefix{}, false
	}
	if addr.Is4() && total == 128 {
		ones -= 96
	}
	p := netip.PrefixFrom(addr, ones)
	return p, p.IsValid()
}

// parseRoutes4 reads /proc/net/route: addresses are hex in host byte order
// (little-endian on x86_64 and aarch64).
//
//	Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
func parseRoutes4(r io.Reader) []Route {
	var out []Route
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		dst, ok1 := hexAddr4(f[1])
		gw, ok2 := hexAddr4(f[2])
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		metric, err2 := strconv.Atoi(f[6])
		mask, err3 := strconv.ParseUint(f[7], 16, 32)
		if !ok1 || !ok2 || err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if flags&rtfUp == 0 || flags&rtfReject != 0 {
			continue
		}
		ones := bits.OnesCount32(uint32(mask))
		rt := Route{Dst: netip.PrefixFrom(dst, ones).Masked(), Interface: f[0], Metric: metric}
		if flags&rtfGateway != 0 && !gw.IsUnspecified() {
			rt.Gateway = gw
		}
		out = append(out, rt)
	}
	return out
}

func hexAddr4(s string) (netip.Addr, bool) {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b), true
}

// parseRoutes6 reads /proc/net/ipv6_route:
//
//	dst dst_len src src_len next_hop metric refcnt use flags iface
//
// Routes of lo (local addresses), link-local and multicast are left out.
func parseRoutes6(r io.Reader) []Route {
	var out []Route
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[9] == "lo" {
			continue
		}
		dst, ok1 := hexAddr6(f[0])
		plen, err1 := strconv.ParseUint(f[1], 16, 8)
		gw, ok2 := hexAddr6(f[4])
		metric, err2 := strconv.ParseUint(f[5], 16, 32)
		flags, err3 := strconv.ParseUint(f[8], 16, 32)
		if !ok1 || !ok2 || err1 != nil || err2 != nil || err3 != nil || plen > 128 {
			continue
		}
		if flags&rtfUp == 0 || flags&rtfReject != 0 || dst.IsLinkLocalUnicast() || dst.IsMulticast() {
			continue
		}
		rt := Route{Dst: netip.PrefixFrom(dst, int(plen)).Masked(), Interface: f[9], Metric: int(metric)}
		if !gw.IsUnspecified() {
			rt.Gateway = gw
		}
		out = append(out, rt)
	}
	return out
}

func hexAddr6(s string) (netip.Addr, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(b)), true
}
