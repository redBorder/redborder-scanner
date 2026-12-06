package job

import (
	"context"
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
