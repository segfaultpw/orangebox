package version

import "testing"

func TestStringPrefersStampedVersion(t *testing.T) {
	if String() == "" {
		t.Fatal("String() is empty without a stamp")
	}
	old := stamped
	t.Cleanup(func() { stamped = old })
	stamped = "v9.8.7"
	if got := String(); got != "v9.8.7" {
		t.Fatalf("String() = %q, want the stamped version", got)
	}
}
