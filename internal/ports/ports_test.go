package ports

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"redborder-scanner/internal/rules"
)

func TestParse(t *testing.T) {
	got, err := Parse("443, 22,80-82,22")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 81, 82, 443}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// ISS-16: strip all Unicode whitespace (\t, \n, \r, spaces, NBSP).
	gotWS, err := Parse("22,\t80,\n443,\r\n8080\u00a0-\u00a08081")
	if err != nil {
		t.Fatalf("Parse with whitespace failed: %v", err)
	}
	wantWS := []int{22, 80, 443, 8080, 8081}
	if !reflect.DeepEqual(gotWS, wantWS) {
		t.Fatalf("Parse whitespace got %v, want %v", gotWS, wantWS)
	}

	for _, bad := range []string{"0", "70000", "90-80", "a", "", " \t\n "} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestLists(t *testing.T) {
	if len(All()) != 65535 {
		t.Fatal("all")
	}
	wk := WellKnown()
	if wk[0] != 1 || len(wk) < 1024 {
		t.Fatal("well known")
	}
	c := CommonSorted()
	for i := 1; i < len(c); i++ {
		if c[i] <= c[i-1] {
			t.Fatal("common not sorted/unique")
		}
	}

	// Common itself must be deduplicated.
	seen := map[int]bool{}
	for _, p := range Common {
		if seen[p] {
			t.Fatalf("duplicate port %d in Common", p)
		}
		seen[p] = true
	}
	if len(Common) != len(c) {
		t.Fatalf("Common length %d != CommonSorted length %d", len(Common), len(c))
	}
}

func TestFromPack(t *testing.T) {
	// nil pack falls back to defaults.
	if !reflect.DeepEqual(CommonFrom(nil), CommonSorted()) {
		t.Fatal("CommonFrom(nil) != CommonSorted()")
	}
	if !reflect.DeepEqual(WellKnownFrom(nil), WellKnown()) {
		t.Fatal("WellKnownFrom(nil) != WellKnown()")
	}
	if !reflect.DeepEqual(DiscoveryTCPFrom(nil), DiscoveryTCP) {
		t.Fatal("DiscoveryTCPFrom(nil) != DiscoveryTCP")
	}
	if !reflect.DeepEqual(UDPFrom(nil), UDP) {
		t.Fatal("UDPFrom(nil) != UDP")
	}

	dir := t.TempDir()
	override := `
ports:
  common: [22, 80, 8443]
  add_common: [9090, 22]
  discovery_tcp: [443, 22]
  udp: [53, 161]
  add_udp: [5353]
`
	if err := os.WriteFile(filepath.Join(dir, "ports.yaml"), []byte(override), 0o644); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.Load(dir)
	if err != nil {
		t.Fatalf("rules.Load failed: %v", err)
	}

	wantCommon := []int{22, 80, 8443, 9090}
	if got := CommonFrom(pack); !reflect.DeepEqual(got, wantCommon) {
		t.Fatalf("CommonFrom(pack) = %v, want %v", got, wantCommon)
	}
	wk := WellKnownFrom(pack)
	if len(wk) != 1024+2 || wk[len(wk)-2] != 8443 || wk[len(wk)-1] != 9090 {
		t.Fatalf("WellKnownFrom(pack) unexpected: len=%d tail=%v", len(wk), wk[len(wk)-3:])
	}
	if got := DiscoveryTCPFrom(pack); !reflect.DeepEqual(got, []int{443, 22}) {
		t.Fatalf("DiscoveryTCPFrom(pack) = %v", got)
	}
	if got := UDPFrom(pack); !reflect.DeepEqual(got, []int{53, 161, 5353}) {
		t.Fatalf("UDPFrom(pack) = %v", got)
	}
}
