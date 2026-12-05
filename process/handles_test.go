//go:build windows

package process

import (
	"os"
	"testing"
)

func TestHandles(t *testing.T) {
	handles, err := Handles(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Handles() failed: %v", err)
	}
	if len(handles) == 0 {
		t.Fatal("Handles() returned empty slice")
	}
	t.Logf("Handles returned %d handles", len(handles))

	var typeCounts = make(map[string]int)
	for _, h := range handles {
		if h.TypeName != "" {
			typeCounts[h.TypeName]++
		}
	}
	for tn, count := range typeCounts {
		t.Logf("  Type %q: %d", tn, count)
	}
}
