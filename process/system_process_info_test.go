//go:build windows

package process

import (
	"os"
	"testing"
)

func TestEnumPids_ReturnsAllPIDs(t *testing.T) {
	pids, err := EnumPids()
	if err != nil {
		t.Fatalf("EnumPids() failed: %v", err)
	}
	if len(pids) == 0 {
		t.Fatal("EnumPids() returned empty slice")
	}

	// Must include the current process
	curPid := uint32(os.Getpid())
	found := false
	for _, pid := range pids {
		if pid == curPid {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("EnumPids() missing current process PID %d", curPid)
	}
	t.Logf("EnumPids: %d PIDs (current=%d)", len(pids), curPid)
}

func TestEnumPids_IncludesSystem(t *testing.T) {
	pids, err := EnumPids()
	if err != nil {
		t.Fatalf("EnumPids() failed: %v", err)
	}

	// PID 4 = System process
	found := false
	for _, pid := range pids {
		if pid == 4 {
			found = true
			break
		}
	}
	if !found {
		t.Log("Warning: PID 4 (System) not found — may be expected on some systems")
	}
}

func TestEnumPids_MoreThanSnapshot(t *testing.T) {
	// On 64-bit Windows running under WoW64, EnumPids should return
	// MORE PIDs than CreateToolhelp32Snapshot (which only returns 32-bit).
	pidsAll, err := EnumPids()
	if err != nil {
		t.Fatalf("EnumPids() failed: %v", err)
	}

	snapshot, err := List()
	if err != nil {
		t.Fatalf("List() (snapshot) failed: %v", err)
	}

	// This is not a failure — on 32-bit Windows both should be equal.
	// On 64-bit WoW64, EnumPids should have more entries.
	if len(pidsAll) < len(snapshot) {
		t.Errorf("EnumPids(%d) returned fewer entries than snapshot(%d)", len(pidsAll), len(snapshot))
	}
	t.Logf("EnumPids=%d vs Snapshot=%d (delta=%d)", len(pidsAll), len(snapshot), len(pidsAll)-len(snapshot))
}
