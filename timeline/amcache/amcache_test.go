//go:build windows

package amcache

import "testing"

func TestParse(t *testing.T) {
	entries, err := Parse(`C:\Windows\appcompat\Programs\Amcache.hve`)
	if err != nil {
		t.Skipf("Amcache.hve not accessible: %v", err)
	}
	t.Logf("Found %d Amcache entries", len(entries))
	for _, e := range entries {
		if e.Path == "" {
			continue
		}
		t.Logf("  %s (size=%d)", e.Path, e.Size)
		if len(entries) > 10 {
			break
		}
	}
}
