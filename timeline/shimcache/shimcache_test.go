//go:build windows

package shimcache

import "testing"

func TestParseFromSystem(t *testing.T) {
	entries, err := ParseFromSystem()
	if err != nil {
		t.Fatalf("ParseFromSystem() error = %v", err)
	}
	t.Logf("Found %d Shimcache entries", len(entries))
	for _, e := range entries {
		if e.Path == "" {
			t.Error("Entry with empty Path")
		}
	}
	for i, e := range entries {
		if i >= 10 {
			break
		}
		t.Logf("  %s", e.Path)
	}
}
