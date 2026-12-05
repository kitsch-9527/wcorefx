//go:build windows

package dns

import (
	"errors"
	"strings"
	"testing"
)

func TestCache(t *testing.T) {
	entries, err := Cache()
	if err == nil {
		t.Logf("Found %d DNS cache entries", len(entries))
		for _, e := range entries {
			if e.Name != "" {
				t.Logf("  %s -> %s (type=%d TTL=%d)", e.Name, e.Data, e.Type, e.TTL)
				break
			}
		}
		return
	}
	if errors.Is(err, ErrLayout) {
		t.Logf("the cache table of this version of Windows has a layout that the package does not read: %v", err)
		return
	}
	if strings.Contains(err.Error(), "Incorrect function") {
		t.Skip("DnsGetCacheDataTable is not available on this version of Windows")
	}
	t.Fatalf("Cache() failed: %v", err)
}
