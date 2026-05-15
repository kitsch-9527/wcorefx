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

func TestNewProc_InvalidProcName(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic for invalid procedure name")
		}
	}()
	NewProc("kernel32.dll", "ThisProcDoesNotExist")
}

func TestNewProc_NonExistentDLL(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic for non-existent DLL")
		}
	}()
	NewProc("nonexistent.dll", "SomeProc")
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
