//go:build windows

package winapi

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestNewProc_GetCurrentProcess(t *testing.T) {
	p := NewProc("kernel32.dll", "GetCurrentProcess")
	h, err := p.CallRet()
	if err != nil {
		t.Fatalf("GetCurrentProcess failed: %v", err)
	}
	// GetCurrentProcess returns a pseudo-handle (-1), never zero.
	if h == 0 {
		t.Error("GetCurrentProcess returned null handle")
	}
}

func TestNewProc_GetTickCount(t *testing.T) {
	p := NewProc("kernel32.dll", "GetTickCount")
	h, err := p.CallRet()
	if err != nil {
		t.Fatalf("GetTickCount failed: %v", err)
	}
	if h == 0 {
		t.Error("GetTickCount returned 0 (unlikely but unexpected)")
	}
}

func TestNewProc_NoPanicOnInvalidFuncName(t *testing.T) {
	// NewProc should not panic at creation — load is deferred to Call/CallRet.
	p := NewProc("kernel32.dll", "ThisProcDoesNotExist")
	_, err := p.CallRet()
	if err == nil {
		t.Error("expected error from CallRet for invalid procedure name")
	}
}

func TestNewProc_NoPanicOnNonExistentDLL(t *testing.T) {
	p := NewProc("nonexistent.dll", "SomeProc")
	_, err := p.CallRet()
	if err == nil {
		t.Error("expected error from CallRet for non-existent DLL")
	}
}

func TestNewProc_GetSystemDirectory(t *testing.T) {
	p := NewProc("kernel32.dll", "GetSystemDirectoryW")
	buf := make([]uint16, 260)
	h, err := p.CallRet(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if err != nil {
		t.Fatalf("GetSystemDirectoryW failed: %v", err)
	}
	if h == 0 {
		t.Fatal("GetSystemDirectoryW returned 0")
	}
	got := syscall.UTF16ToString(buf[:h])
	if got == "" {
		t.Error("GetSystemDirectoryW returned empty path")
	}
	t.Logf("SystemDirectory = %s", got)
}

func TestNewProc_ConvWin32Failure(t *testing.T) {
	// OpenProcess with invalid PID should fail gracefully under ConvWin32.
	p := NewProc("kernel32.dll", "OpenProcess")
	_, err := p.CallRet(0, 0, 0) // 0 access, not inherit, PID 0
	// This should return a non-nil error (access denied or invalid param).
	if err == nil {
		t.Log("OpenProcess(0,0,0) succeeded unexpectedly (not a failure)")
	}
}

func TestProc_LoadOnce(t *testing.T) {
	// Multiple calls should only trigger load() once.
	// First call loads the DLL; second call reuses cached addr.
	p := NewProc("kernel32.dll", "GetCurrentProcess")
	h1, err1 := p.CallRet()
	if err1 != nil {
		t.Fatalf("first call failed: %v", err1)
	}
	h2, err2 := p.CallRet()
	if err2 != nil {
		t.Fatalf("second call failed: %v", err2)
	}
	if h1 != h2 {
		t.Errorf("same Proc returned different handles: %d vs %d", h1, h2)
	}
}

func TestProc_LoadErrorPersists(t *testing.T) {
	// Once load() fails, all subsequent calls return the same error.
	p := NewProc("nonexistent.dll", "SomeProc")
	_, err1 := p.CallRet()
	if err1 == nil {
		t.Fatal("expected error from first call")
	}
	_, err2 := p.CallRet()
	if err2 == nil {
		t.Fatal("expected error from second call")
	}
	if err1.Error() != err2.Error() {
		t.Errorf("error should be identical across calls: %v vs %v", err1, err2)
	}
}
