//go:build windows

// Package directsys provides NT native calls that golang.org/x/sys/windows
// does not expose.
//
// The calls go through function pointers resolved from ntdll.dll when the
// package is initialized and return the raw NTSTATUS of the call.
package directsys

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// NtQueryVirtualMemory issues an NtQueryVirtualMemory syscall through ntdll.
// MemoryInformationClass is hardcoded to 0 (MemoryBasicInformation).
// ReturnLength is not returned (NULL).
func NtQueryVirtualMemory(handle uintptr, addr uintptr, mbi unsafe.Pointer, size uintptr) int32 {
	r1, _, _ := syscall.SyscallN(ntQueryVirtualMempl, handle, addr, 0, uintptr(mbi), uintptr(size), 0)
	return int32(r1)
}

// NtReadVirtualMemory issues an NtReadVirtualMemory syscall through ntdll.
func NtReadVirtualMemory(handle uintptr, addr uintptr, buf unsafe.Pointer, size uintptr, nread unsafe.Pointer) int32 {
	r1, _, _ := syscall.SyscallN(ntReadVirtualMempl, handle, addr, uintptr(buf), size, uintptr(nread))
	return int32(r1)
}

// ntdll function pointers for multi-arg syscalls (resolved at init).
var (
	ntQueryVirtualMempl uintptr
	ntReadVirtualMempl  uintptr
)

func init() {
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	ntQueryVirtualMempl = ntdll.NewProc("NtQueryVirtualMemory").Addr()
	ntReadVirtualMempl = ntdll.NewProc("NtReadVirtualMemory").Addr()
}
