package ports

import "testing"

func TestParse(t *testing.T) {
	got, err := Parse("443, 22,80-82,22")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 81, 82, 443}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
	for _, bad := range []string{"0", "70000", "90-80", "a", ""} {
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
}
