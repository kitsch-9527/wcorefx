//go:build windows

package shellbags

import "testing"

func TestParseMru(t *testing.T) {
	entries, err := ParseMru()
	if err != nil {
		t.Fatalf("ParseMru() error = %v", err)
	}
	t.Logf("Found %d shellbag entries", len(entries))
	for i, e := range entries {
		if i >= 10 {
			break
		}
		t.Logf("  %s", e.Path)
	}
}
