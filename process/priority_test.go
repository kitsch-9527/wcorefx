//go:build windows

package process

import (
	"os"
	"testing"
)

func TestPriority(t *testing.T) {
	pri, err := Priority(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Priority() failed: %v", err)
	}
	// Known priority values: 4, 6, 8, 10, 13, 24
	known := map[int32]bool{4: true, 6: true, 8: true, 10: true, 13: true, 24: true}
	if !known[pri] {
		t.Errorf("Priority() returned unexpected value: %d", pri)
	}
	t.Logf("Current process priority: %d", pri)
}
