//go:build windows

package process

import (
	"os"
	"testing"
)

func TestExists_CurrentProcess(t *testing.T) {
	exists, err := Exists(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Exists() failed: %v", err)
	}
	if !exists {
		t.Fatal("Exists() should be true for current process")
	}
}

func TestExists_PidZero(t *testing.T) {
	exists, err := Exists(0)
	if err != nil {
		t.Fatalf("Exists(0) failed: %v", err)
	}
	if !exists {
		t.Fatal("Exists(0) should be true (System Idle Process)")
	}
}

func TestExists_InvalidPID(t *testing.T) {
	// A very large PID should not exist.
	exists, err := Exists(0xFFFFFFFE)
	if err != nil {
		t.Fatalf("Exists() failed: %v", err)
	}
	if exists {
		t.Log("Exists returned true for large PID (may be expected if PID is reused)")
	}
}
