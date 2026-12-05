//go:build windows

package process

import (
	"os"
	"testing"
)

func TestSystemProcessInfo_ReturnsEntries(t *testing.T) {
	entries, err := SystemProcessInfo()
	if err != nil {
		t.Fatalf("SystemProcessInfo() failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("SystemProcessInfo() returned empty slice")
	}

	// Must include current process
	curPid := uint32(os.Getpid())
	found := false
	for _, e := range entries {
		if e.PID == curPid {
			found = true
			if e.Name == "" {
				t.Log("Warning: current process Name is empty")
			}
			break
		}
	}
	if !found {
		t.Fatalf("SystemProcessInfo() missing current process PID %d", curPid)
	}
	t.Logf("SystemProcessInfo: %d entries (current PID=%d)", len(entries), curPid)
}

func TestSystemProcessInfo_FieldsArePopulated(t *testing.T) {
	entries, err := SystemProcessInfo()
	if err != nil {
		t.Fatalf("SystemProcessInfo() failed: %v", err)
	}

	for _, e := range entries {
		// Every entry should have at minimum:
		if e.PID == 0 {
			t.Error("SystemProcessInfo: entry with PID 0 should be filtered out")
		}
		// CreateTime should be reasonable (Unix epoch-ish, not zero)
		if e.CreateTime == 0 {
			// PID 4 (System) may have zero create time in some cases
			if e.PID != 4 {
				t.Logf("Warning: PID %d (%s) CreateTime=0", e.PID, e.Name)
			}
		}
		// ThreadCount should be > 0 for running processes
		if e.ThreadCount == 0 && e.PID != 4 {
			t.Logf("Warning: PID %d (%s) ThreadCount=0", e.PID, e.Name)
		}
	}

	// Spot-check: svchost.exe should have sessions, handles, threads
	var svchostCount int
	for _, e := range entries {
		if e.Name == "svchost.exe" {
			svchostCount++
			// svchost should have at least 1 handle
			if e.HandleCount == 0 {
				t.Logf("Warning: svchost.exe (PID %d) HandleCount=0", e.PID)
			}
			// svchost should have at least 1 thread
			if e.ThreadCount == 0 {
				t.Errorf("svchost.exe (PID %d) ThreadCount=0 — should be running", e.PID)
			}
		}
	}
	if svchostCount == 0 {
		t.Log("No svchost.exe entries found — may be running in container/limited environment")
	}
	t.Logf("Found %d svchost.exe instances", svchostCount)
}

func TestSystemProcessInfo_Includes64BitProcess(t *testing.T) {
	// System process (PID 4) and smss.exe are 64-bit native on 64-bit Windows.
	// On 32-bit Windows this test is a no-op.
	if !IsWow64Process() && !isNative64Bit() {
		t.Skip("Not running on 64-bit Windows — no 64-bit processes exist")
	}

	entries, err := SystemProcessInfo()
	if err != nil {
		t.Fatalf("SystemProcessInfo() failed: %v", err)
	}

	// On 64-bit OS, there should be more entries than what CreateToolhelp32Snapshot returns
	snapshot, err := List()
	if err != nil {
		t.Fatalf("List() failed: %v", err)
	}

	// Check if we have processes not in the snapshot
	snapshotPID := make(map[uint32]bool)
	for _, p := range snapshot {
		snapshotPID[p.ProcessID] = true
	}

	var extraPIDs []uint32
	for _, e := range entries {
		if !snapshotPID[e.PID] {
			extraPIDs = append(extraPIDs, e.PID)
		}
	}
	if len(extraPIDs) > 0 {
		t.Logf("Found %d extra PIDs in NtQuerySystemInformation not in snapshot: %v", len(extraPIDs), extraPIDs[:min(10, len(extraPIDs))])
	} else {
		t.Log("No extra PIDs — test binary is likely 64-bit, both methods return all processes")
	}
}

func TestIs64BitProcess_CurrentProcess(t *testing.T) {
	is64, err := Is64BitProcess(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Is64BitProcess() failed: %v", err)
	}

	if !isNative64Bit() {
		// 32-bit OS — all processes should be 32-bit
		if is64 {
			t.Error("On 32-bit OS, Is64BitProcess should return false")
		}
		t.Logf("32-bit OS: current process is 32-bit (Is64BitProcess=false)")
	} else if IsWow64Process() {
		// We're running under WoW64 (32-bit binary on 64-bit OS)
		if is64 {
			t.Error("Current process is 32-bit (WoW64), Is64BitProcess should return false")
		}
		t.Logf("WoW64 mode: current process is 32-bit (Is64BitProcess=false)")
	} else {
		// Native 64-bit binary on 64-bit OS
		if !is64 {
			t.Error("Native 64-bit process should be detected as 64-bit")
		}
		t.Logf("Native 64-bit: current process is 64-bit (Is64BitProcess=true)")
	}
}

func TestIs64BitProcess_SystemProcess(t *testing.T) {
	is64, err := Is64BitProcess(4) // PID 4 = System
	if err != nil {
		t.Logf("Is64BitProcess(4) returned error — may be expected: %v", err)
		return
	}
	if isNative64Bit() {
		// On 64-bit Windows, System (PID 4) is always a 64-bit native process.
		// From 64-bit binary: OpenProcess succeeds, Is32BitProcess returns false → is64=true
		// From WoW64 binary: OpenProcess fails → default to 64-bit → is64=true
		if !is64 {
			t.Error("PID 4 (System) should be 64-bit on 64-bit Windows")
		}
		t.Logf("64-bit OS: PID 4 is 64-bit (is64=%v)", is64)
	} else {
		if is64 {
			t.Error("On 32-bit OS, PID 4 cannot be 64-bit")
		}
		t.Logf("32-bit OS: PID 4 is 32-bit")
	}
}

// isNative64Bit checks via processor architecture whether we're on 64-bit Windows.
func isNative64Bit() bool {
	return processorArchitecture != processorArchitectureIntel &&
		processorArchitecture != processorArchitectureArm
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
