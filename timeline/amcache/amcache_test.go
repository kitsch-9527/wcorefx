//go:build windows

package amcache

import (
	"errors"
	"testing"
)

func TestParse(t *testing.T) {
	entries, err := Parse(`C:\Windows\appcompat\Programs\Amcache.hve`)
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skipf("the live registry does not expose Amcache: %v", err)
		}
		t.Fatalf("Parse() failed: %v", err)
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
