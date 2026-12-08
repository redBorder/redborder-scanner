package checks_test

import (
	"os"
	"path/filepath"
	"testing"

	"redborder-scanner/internal/checks"
	"redborder-scanner/internal/report"
	"redborder-scanner/internal/rules"
)

func TestDefaultCatalogCompleteness(t *testing.T) {
	allIDs := []string{
		checks.TelnetEnabled,
		checks.FTPAnonymous,
		checks.FTPCleartext,
		checks.SMBv1Enabled,
		checks.SMBSigningNotRequired,
		checks.RemoteShell,
		checks.TLS10Enabled,
		checks.TLS11Enabled,
		checks.TLSSweet32,
		checks.TLSRC4,
		checks.TLSCertExpired,
		checks.TLSCertSelfSigned,
		checks.TLSCertExpiring,
		checks.TLSWeakKey,
		checks.TLSSHA1Signature,
		checks.TLSMD5Signature,
		checks.TLSCertNotYetValid,
		checks.SSHWeakKex,
		checks.SSHCBCCiphers,
		checks.SSHWeakMAC,
		checks.SSHv1,
		checks.SSHWeakCiphers,
		checks.SSHTerrapin,
		checks.RedisNoAuth,
		checks.ElasticNoAuth,
		checks.DockerAPINoAuth,
		checks.MemcachedExposed,
		checks.MongoDBNoAuth,
		checks.VNCNoAuth,
		checks.KubeletNoAuth,
		checks.EtcdNoAuth,
		checks.SNMPDefaultCommunity,
		checks.DNSOpenResolver,
		checks.SSDPExposed,
		checks.MemcachedUDP,
		checks.HTTPVersionDisclosure,
		checks.HTTPCleartextLogin,
		checks.OTProtocolExposed,
		checks.RDPExposed,
	}

	if got := len(checks.Catalog); got != len(allIDs) {
		t.Fatalf("Catalog has %d entries, want %d", got, len(allIDs))
	}
	for _, id := range allIDs {
		c, ok := checks.Catalog[id]
		if !ok {
			t.Errorf("Catalog missing check %s", id)
			continue
		}
		if c.ID != id || c.Title == "" || c.Family == "" {
			t.Errorf("invalid check entry %s: %+v", id, c)
		}
		if got, ok := checks.Lookup(nil, id); !ok || got.ID != id {
			t.Errorf("Lookup(nil, %s) failed: ok=%v", id, ok)
		}
	}

	// Verify List() and ListFrom(nil) are sorted and match Catalog size.
	list := checks.List()
	if len(list) != len(allIDs) {
		t.Fatalf("List() returned %d entries, want %d", len(list), len(allIDs))
	}
	for i := 1; i < len(list); i++ {
		if list[i].ID <= list[i-1].ID {
			t.Fatalf("List() not sorted at %d: %s <= %s", i, list[i].ID, list[i-1].ID)
		}
	}
	listFromNil := checks.ListFrom(nil)
	if len(listFromNil) != len(list) {
		t.Fatalf("ListFrom(nil) length %d != List() length %d", len(listFromNil), len(list))
	}
}

func TestNewAndPanicOnUnknown(t *testing.T) {
	f := checks.New(checks.SSHTerrapin, 22, "tcp", "chacha20 without strict kex")
	if f.CheckID != checks.SSHTerrapin || f.Port != 22 || f.Protocol != "tcp" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.Severity != report.SevMedium || f.CVSS != 5.9 || len(f.CVEs) != 1 || f.CVEs[0] != "CVE-2023-48795" {
		t.Fatalf("finding metadata mismatch: %+v", f)
	}
	if f.Evidence != "chacha20 without strict kex" {
		t.Fatalf("unexpected evidence: %q", f.Evidence)
	}

	// NewFrom(nil, ...) falls back to default pack.
	f2 := checks.NewFrom(nil, checks.EtcdNoAuth, 2379, "tcp", "GET /version")
	if f2.CheckID != checks.EtcdNoAuth || f2.Severity != report.SevCritical {
		t.Fatalf("NewFrom(nil, ...) mismatch: %+v", f2)
	}

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected New with unknown check ID to panic")
		}
	}()
	checks.New("RBS-UNKNOWN", 80, "tcp", "none")
}

func TestPackOverridesAndDisabledChecks(t *testing.T) {
	dir := t.TempDir()
	yamlContent := `
checks:
  - id: RBS-1001
    disabled: true
  - id: RBS-1501
    title: Custom Version Disclosure
    severity: high
    cvss: 7.2
  - id: RBS-9901
    title: Custom App Finding
    family: Custom
    severity: critical
    cvss: 9.5
    description: Custom desc
    solution: Custom sol
    cves: ["CVE-2025-0001"]
`
	if err := os.WriteFile(filepath.Join(dir, "override.yaml"), []byte(yamlContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pack, err := rules.LoadDirs(rules.DefaultDir(), dir)
	if err != nil {
		t.Fatalf("rules.Load failed: %v", err)
	}

	// Disabled check is absent from Lookup and ListFrom, and NewFrom panics on it.
	if _, ok := checks.Lookup(pack, checks.TelnetEnabled); ok {
		t.Fatal("disabled check RBS-1001 should not be found via Lookup")
	}
	for _, c := range checks.ListFrom(pack) {
		if c.ID == checks.TelnetEnabled {
			t.Fatal("disabled check RBS-1001 should not appear in ListFrom")
		}
	}

	// Overridden check reflects YAML override.
	f := checks.NewFrom(pack, checks.HTTPVersionDisclosure, 80, "tcp", "Server: nginx/1.0")
	if f.Title != "Custom Version Disclosure" || f.Severity != report.SevHigh || f.CVSS != 7.2 {
		t.Fatalf("overridden finding mismatch: %+v", f)
	}

	// Newly added custom check works via Lookup and NewFrom.
	custom := checks.NewFrom(pack, "RBS-9901", 8080, "tcp", "exposed")
	if custom.Title != "Custom App Finding" || custom.Severity != report.SevCritical || len(custom.CVEs) != 1 {
		t.Fatalf("custom finding mismatch: %+v", custom)
	}

	// Panic on disabled check in NewFrom.
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected NewFrom on disabled check to panic")
		}
	}()
	checks.NewFrom(pack, checks.TelnetEnabled, 23, "tcp", "telnet")
}
