//go:build windows

package process

import (
	"os"
	"testing"
)

func TestIOCounters(t *testing.T) {
	io, err := IOCounters(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("IOCounters() failed: %v", err)
	}
	if io == nil {
		t.Fatal("IOCounters() returned nil")
	}
	// At minimum, some operations should have occurred for a live process.
	if io.ReadOperationCount == 0 && io.WriteOperationCount == 0 && io.OtherOperationCount == 0 {
		t.Log("IOCounters: all operation counts are zero (unexpected for a live process)")
	}
}
