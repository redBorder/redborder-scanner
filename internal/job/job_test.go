package job

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const token = "0123456789abcdef0123456789abcdef"

func TestParseValidJobAppliesDefaults(t *testing.T) {
	j, err := Parse(strings.NewReader(`{"version":1,"run_id":7,"token":"` + token + `","callback_url":"https://webui.service/api/v1/scanner/runs/7","targets":["10.0.0.0/30"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if j.Policy.PortScope != ScopeCommon || !j.Policy.PingICMP || !j.Policy.PingTCP {
		t.Fatalf("defaults not applied: %+v", j.Policy)
	}
	if j.Policy.MaxHosts != 32 || j.Policy.Rate != 1000 {
		t.Fatalf("performance defaults: %+v", j.Policy)
	}
}

func TestSafeModeCapsPerformance(t *testing.T) {
	j, err := Parse(strings.NewReader(`{"version":1,"run_id":7,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1"],"policy":{"safe_mode":true,"rate":5000,"max_hosts":200}}`))
	if err != nil {
		t.Fatal(err)
	}
	if j.Policy.Rate != 200 || j.Policy.MaxHosts != 16 {
		t.Fatalf("safe mode not capped: %+v", j.Policy)
	}
}

func TestParseRejectsBadJobs(t *testing.T) {
	cases := map[string]string{
		"version":  `{"version":2,"run_id":1,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1"]}`,
		"token":    `{"version":1,"run_id":1,"token":"short","callback_url":"http://x/y","targets":["10.0.0.1"]}`,
		"callback": `{"version":1,"run_id":1,"token":"` + token + `","callback_url":"ftp://x","targets":["10.0.0.1"]}`,
		"targets":  `{"version":1,"run_id":1,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1;rm -rf /"]}`,
		"big":      `{"version":1,"run_id":1,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.0/8"]}`,
		"scope":    `{"version":1,"run_id":1,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1"],"policy":{"port_scope":"custom"}}`,
	}
	for name, body := range cases {
		if _, err := Parse(strings.NewReader(body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestExpandTargets(t *testing.T) {
	targets, err := ParseTargetList([]string{"192.168.1.0/29, 192.168.1.20-22\n10.0.0.5", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	excl, err := ParseTargetList([]string{"192.168.1.3", "192.168.1.21"})
	if err != nil {
		t.Fatal(err)
	}
	addrs, _, err := Expand(context.Background(), targets, excl)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range addrs {
		got = append(got, a.String())
	}
	want := "10.0.0.5 192.168.1.1 192.168.1.2 192.168.1.4 192.168.1.5 192.168.1.6 192.168.1.20 192.168.1.22"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v\nwant %s", got, want)
	}
}

func TestShortRangeAndIPv6(t *testing.T) {
	targets, err := ParseTargetList([]string{"10.1.1.250-252", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	addrs, _, err := Expand(context.Background(), targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 4 {
		t.Fatalf("got %v", addrs)
	}
}

func TestExpandSkipsLoopback(t *testing.T) {
	targets, err := ParseTargetList([]string{"127.0.0.1", "127.0.0.0/30", "::1", "10.0.0.7"})
	if err != nil {
		t.Fatal(err)
	}
	addrs, _, err := Expand(context.Background(), targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "10.0.0.7" {
		t.Fatalf("loopback not skipped: %v", addrs)
	}
}

func TestTimeoutPolicyDefaultsAndClamps(t *testing.T) {
	base := `{"version":1,"run_id":7,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1"],"policy":`

	jDef, err := Parse(strings.NewReader(base + `{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if jDef.Policy.HostTimeoutS != 0 || jDef.Policy.MaxDurationS != 0 ||
		jDef.Policy.ConnectTimeoutMs != 1500 || jDef.Policy.ReadTimeoutMs != 3000 {
		t.Fatalf("unexpected defaults: %+v", jDef.Policy)
	}

	jAll, err := Parse(strings.NewReader(base + `{"port_scope":"all","safe_mode":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if jAll.Policy.HostTimeoutS != 0 {
		t.Fatalf("port_scope all should not impose implicit host timeout, got %d", jAll.Policy.HostTimeoutS)
	}

	jCustom, err := Parse(strings.NewReader(base + `{"host_timeout_s":600,"max_duration_s":1800,"connect_timeout_ms":5000,"read_timeout_ms":10000}}`))
	if err != nil {
		t.Fatal(err)
	}
	if jCustom.Policy.HostTimeoutS != 600 || jCustom.Policy.MaxDurationS != 1800 ||
		jCustom.Policy.ConnectTimeoutMs != 5000 || jCustom.Policy.ReadTimeoutMs != 10000 {
		t.Fatalf("unexpected custom timeouts: %+v", jCustom.Policy)
	}

	jNeg, err := Parse(strings.NewReader(base + `{"host_timeout_s":-10,"max_duration_s":-5,"connect_timeout_ms":-1,"read_timeout_ms":-2}}`))
	if err != nil {
		t.Fatal(err)
	}
	if jNeg.Policy.HostTimeoutS != 0 || jNeg.Policy.MaxDurationS != 0 ||
		jNeg.Policy.ConnectTimeoutMs != 1500 || jNeg.Policy.ReadTimeoutMs != 3000 {
		t.Fatalf("negative values not defaulted: %+v", jNeg.Policy)
	}

	jHigh, err := Parse(strings.NewReader(base + `{"host_timeout_s":99999,"max_duration_s":999999,"connect_timeout_ms":999999,"read_timeout_ms":999999}}`))
	if err != nil {
		t.Fatal(err)
	}
	if jHigh.Policy.HostTimeoutS != 3600 || jHigh.Policy.MaxDurationS != 86400 ||
		jHigh.Policy.ConnectTimeoutMs != 30000 || jHigh.Policy.ReadTimeoutMs != 60000 {
		t.Fatalf("high values not clamped: %+v", jHigh.Policy)
	}
}

func TestValidateCustomPorts(t *testing.T) {
	base := `{"version":1,"run_id":7,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1"],"policy":{"port_scope":"custom","ports":`

	if _, err := Parse(strings.NewReader(base + `"22,80,8000-8010"}}`)); err != nil {
		t.Fatalf("valid custom ports rejected: %v", err)
	}
	for _, bad := range []string{`""`, `"   "`, `"abc"`, `"99999"`, `"100-50"`, `",,,"`} {
		if _, err := Parse(strings.NewReader(base + bad + `}}`)); err == nil {
			t.Errorf("expected error for custom ports %s", bad)
		}
	}
}

func TestValidateSNMPCommunitiesLimit(t *testing.T) {
	base := `{"version":1,"run_id":7,"token":"` + token + `","callback_url":"http://x/y","targets":["10.0.0.1"],"policy":{"snmp_communities":`
	ten := `["c1","c2","c3","c4","c5","c6","c7","c8","c9","c10"]`
	eleven := `["c1","c2","c3","c4","c5","c6","c7","c8","c9","c10","c11"]`

	if _, err := Parse(strings.NewReader(base + ten + `}}`)); err != nil {
		t.Fatalf("10 SNMP communities rejected: %v", err)
	}
	if _, err := Parse(strings.NewReader(base + eleven + `}}`)); err == nil {
		t.Fatalf("11 SNMP communities should be rejected")
	}
}

func TestParseTargetRangeBugs(t *testing.T) {
	if _, err := ParseTargetList([]string{"10.0.0.1-50abc"}); err == nil {
		t.Fatalf("expected error for short range with trailing garbage")
	}
	specs, err := ParseTargetList([]string{"10.0.0.1-::ffff:10.0.0.5"})
	if err != nil {
		t.Fatalf("IPv4-mapped IPv6 range end rejected: %v", err)
	}
	addrs, _, err := Expand(context.Background(), specs, nil)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	if len(addrs) != 5 || addrs[0].String() != "10.0.0.1" || addrs[4].String() != "10.0.0.5" {
		t.Fatalf("unexpected expanded range: %v", addrs)
	}
}

func TestExpandDropsMulticast(t *testing.T) {
	targets, err := ParseTargetList([]string{"224.0.0.1", "239.255.255.250", "ff02::1", "10.0.0.7"})
	if err != nil {
		t.Fatal(err)
	}
	addrs, _, err := Expand(context.Background(), targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "10.0.0.7" {
		t.Fatalf("multicast not skipped: %v", addrs)
	}
}

func TestExpandExclusionDNSFailClosed(t *testing.T) {
	orig := lookupNetIP
	t.Cleanup(func() { lookupNetIP = orig })

	targets, err := ParseTargetList([]string{"10.0.0.1-10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}

	// DNS failure on excluded hostname must fail closed (return error).
	lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, errors.New("dns servfail")
	}
	excl, err := ParseTargetList([]string{"db.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Expand(context.Background(), targets, excl); err == nil {
		t.Fatalf("expected error when excluded hostname fails DNS")
	}

	// DNS returning 0 addresses on excluded hostname must also fail closed.
	lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, nil
	}
	if _, _, err := Expand(context.Background(), targets, excl); err == nil {
		t.Fatalf("expected error when excluded hostname resolves to 0 addresses")
	}

	// DNS success excludes resolved IPs; prefix exclusions also work.
	lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "db.internal" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.4")}, nil
		}
		return nil, errors.New("unexpected host")
	}
	excl2, err := ParseTargetList([]string{"db.internal", "10.0.0.0/30"}) // 10.0.0.0-3 + 10.0.0.4
	if err != nil {
		t.Fatal(err)
	}
	addrs, _, err := Expand(context.Background(), targets, excl2)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "10.0.0.5" {
		t.Fatalf("expected only 10.0.0.5 remaining, got %v", addrs)
	}
}

func TestExpandTargetHostnameDNS(t *testing.T) {
	orig := lookupNetIP
	t.Cleanup(func() { lookupNetIP = orig })

	lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch host {
		case "ok.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.10"), netip.MustParseAddr("10.0.0.11")}, nil
		case "alias.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.10")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	targets, err := ParseTargetList([]string{"missing.example", "ok.example", "alias.example"})
	if err != nil {
		t.Fatal(err)
	}
	excl, err := ParseTargetList([]string{"10.0.0.11"})
	if err != nil {
		t.Fatal(err)
	}
	addrs, names, err := Expand(context.Background(), targets, excl)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "10.0.0.10" {
		t.Fatalf("unexpected addrs: %v", addrs)
	}
	if got := names[netip.MustParseAddr("10.0.0.10")]; got != "ok.example" {
		t.Fatalf("expected hostname ok.example (not overwritten by alias.example), got %q", got)
	}
	if _, exists := names[netip.MustParseAddr("10.0.0.11")]; exists {
		t.Fatalf("excluded IP 10.0.0.11 should not appear in names map")
	}

	// Canceled ctx returns ctx.Err() instead of silently skipping target hostnames.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Expand(canceled, targets, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Expand(canceled): got %v, want context.Canceled", err)
	}
}

func TestExpandMaxTargetHostsOverflow(t *testing.T) {
	targets, err := ParseTargetList([]string{"10.0.0.0/16", "10.1.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Expand(context.Background(), targets, nil); err == nil {
		t.Fatalf("expected MaxTargetHosts overflow error")
	}
}

func TestExpandIPv4MappedExclusionsAndDedup(t *testing.T) {
	t.Run("mapped-prefix-target-with-ipv4-exclusion-and-dedup", func(t *testing.T) {
		targets, err := ParseTargetList([]string{"::ffff:10.0.0.0/120", "10.0.0.5", "10.0.0.6"})
		if err != nil {
			t.Fatal(err)
		}
		excl, err := ParseTargetList([]string{"10.0.0.5"})
		if err != nil {
			t.Fatal(err)
		}
		addrs, _, err := Expand(context.Background(), targets, excl)
		if err != nil {
			t.Fatal(err)
		}
		seen6 := 0
		for _, a := range addrs {
			if a.Is4In6() {
				t.Fatalf("expected unmapped IPv4 addresses, got %s", a)
			}
			if a.String() == "10.0.0.5" {
				t.Fatalf("excluded host 10.0.0.5 must not appear in expanded targets")
			}
			if a.String() == "10.0.0.6" {
				seen6++
			}
		}
		if seen6 != 1 {
			t.Fatalf("expected 10.0.0.6 exactly once (no IPv4/mapped duplicate), got %d", seen6)
		}
	})

	t.Run("ipv4-target-with-mapped-prefix-exclusion", func(t *testing.T) {
		targets, err := ParseTargetList([]string{"10.0.0.0/30"})
		if err != nil {
			t.Fatal(err)
		}
		excl, err := ParseTargetList([]string{"::ffff:10.0.0.2/128"})
		if err != nil {
			t.Fatal(err)
		}
		addrs, _, err := Expand(context.Background(), targets, excl)
		if err != nil {
			t.Fatal(err)
		}
		if len(addrs) != 1 || addrs[0].String() != "10.0.0.1" {
			t.Fatalf("expected only [10.0.0.1] after excluding ::ffff:10.0.0.2/128, got %v", addrs)
		}
	})

	t.Run("ipv4-range-with-mapped-subnet-exclusion", func(t *testing.T) {
		targets, err := ParseTargetList([]string{"10.0.0.1-10.0.0.4"})
		if err != nil {
			t.Fatal(err)
		}
		excl, err := ParseTargetList([]string{"::ffff:10.0.0.0/126"}) // maps to 10.0.0.0/30 (.0-.3)
		if err != nil {
			t.Fatal(err)
		}
		addrs, _, err := Expand(context.Background(), targets, excl)
		if err != nil {
			t.Fatal(err)
		}
		if len(addrs) != 1 || addrs[0].String() != "10.0.0.4" {
			t.Fatalf("expected only [10.0.0.4] after excluding ::ffff:10.0.0.0/126, got %v", addrs)
		}
	})
}
