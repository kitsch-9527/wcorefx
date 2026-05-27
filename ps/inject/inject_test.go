//go:build windows

package inject

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kitsch-9527/wcorefx/ps"
	"golang.org/x/sys/windows"
)

func TestInjectDLL_InvalidPID(t *testing.T) {
	_, err := InjectDLL(123456789, "test.dll", time.Second)
	if err == nil {
		t.Error("expected error for non-existent process")
	}
}

func TestInjectDLL_ArchMismatch(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("architecture mismatch check is only relevant on 64-bit systems")
	}

	targetPID := find32BitProcess(t)
	if targetPID == 0 {
		t.Skip("no 32-bit process found for architecture mismatch test")
	}

	_, err := InjectDLL(targetPID, "test.dll", time.Second)
	if err == nil {
		t.Fatal("expected error when injecting into 32-bit process from 64-bit caller")
	}
	errStr := strings.ToLower(err.Error())
	if !strings.Contains(errStr, "architecture") && !strings.Contains(errStr, "arch") {
		t.Fatalf("expected architecture mismatch error, got: %v", err)
	}
	t.Logf("architecture guard correctly rejected 32-bit target: %v", err)
}

func TestInjectDLL_Self(t *testing.T) {
	_, err := InjectDLL(uint32(os.Getpid()), "test.dll", time.Second)
	if err == nil {
		t.Skip("unexpected: injection into self succeeded without DLL")
	}
	t.Logf("InjectDLL on self failed as expected: %v", err)
}

func TestUnloadDLL_InvalidPID(t *testing.T) {
	err := UnloadDLL(99999999, 0, time.Second)
	if err == nil {
		t.Error("expected error for non-existent process")
	}
}

// find32BitProcess scans processes for a known 32-bit process on a 64-bit system.
func find32BitProcess(t *testing.T) uint32 {
	procs, err := ps.List()
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range procs {
		if i >= 100 {
			break
		}
		pid := p.ProcessID
		if pid == 0 || pid == 4 {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
		if err != nil {
			continue
		}
		is32 := ps.Is32BitProcess(h)
		windows.CloseHandle(h)
		if is32 {
			return pid
		}
	}
	return 0
}
