package netutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConntrackSafeRateFrom(t *testing.T) {
	write := func(t *testing.T, dir, name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("standard RHEL9 262144 max and 120s timeout", func(t *testing.T) {
		dir := t.TempDir()
		maxP := write(t, dir, "max", "262144\n")
		synP := write(t, dir, "syn", "120\n")
		safe, maxE, synS, ok := conntrackSafeRateFrom(maxP, synP)
		if !ok || safe != 1310 || maxE != 262144 || synS != 120 {
			t.Fatalf("got (%d, %d, %d, %v), want (1310, 262144, 120, true)", safe, maxE, synS, ok)
		}
	})

	t.Run("small proxy 65536 max and 120s timeout", func(t *testing.T) {
		dir := t.TempDir()
		maxP := write(t, dir, "max", "65536\n")
		synP := write(t, dir, "syn", "120\n")
		safe, maxE, synS, ok := conntrackSafeRateFrom(maxP, synP)
		if !ok || safe != 327 || maxE != 65536 || synS != 120 {
			t.Fatalf("got (%d, %d, %d, %v), want (327, 65536, 120, true)", safe, maxE, synS, ok)
		}
	})

	t.Run("tuned host 524288 max and 60s timeout", func(t *testing.T) {
		dir := t.TempDir()
		maxP := write(t, dir, "max", "524288\n")
		synP := write(t, dir, "syn", "60\n")
		safe, maxE, synS, ok := conntrackSafeRateFrom(maxP, synP)
		if !ok || safe != 5242 || maxE != 524288 || synS != 60 {
			t.Fatalf("got (%d, %d, %d, %v), want (5242, 524288, 60, true)", safe, maxE, synS, ok)
		}
	})

	t.Run("missing syn_sent file falls back to 120s", func(t *testing.T) {
		dir := t.TempDir()
		maxP := write(t, dir, "max", "262144\n")
		safe, maxE, synS, ok := conntrackSafeRateFrom(maxP, filepath.Join(dir, "missing"))
		if !ok || safe != 1310 || maxE != 262144 || synS != 120 {
			t.Fatalf("got (%d, %d, %d, %v), want (1310, 262144, 120, true)", safe, maxE, synS, ok)
		}
	})

	t.Run("tiny table floors at conntrackMinSafePPS", func(t *testing.T) {
		dir := t.TempDir()
		maxP := write(t, dir, "max", "1024\n")
		synP := write(t, dir, "syn", "120\n")
		safe, _, _, ok := conntrackSafeRateFrom(maxP, synP)
		if !ok || safe != conntrackMinSafePPS {
			t.Fatalf("got (%d, %v), want (%d, true)", safe, ok, conntrackMinSafePPS)
		}
	})

	t.Run("missing or invalid max returns ok=false", func(t *testing.T) {
		dir := t.TempDir()
		if _, _, _, ok := conntrackSafeRateFrom(filepath.Join(dir, "missing"), filepath.Join(dir, "syn")); ok {
			t.Fatal("expected ok=false for missing max file")
		}
		badP := write(t, dir, "bad", "not-a-number\n")
		if _, _, _, ok := conntrackSafeRateFrom(badP, filepath.Join(dir, "syn")); ok {
			t.Fatal("expected ok=false for non-numeric max")
		}
		zeroP := write(t, dir, "zero", "0\n")
		if _, _, _, ok := conntrackSafeRateFrom(zeroP, filepath.Join(dir, "syn")); ok {
			t.Fatal("expected ok=false for zero max")
		}
	})
}
