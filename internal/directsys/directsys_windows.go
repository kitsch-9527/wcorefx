//go:build windows && 386

package directsys

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntOpenProcessProc uintptr
	ntCloseProc       uintptr
)

func init() {
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	ntOpenProcessProc = ntdll.NewProc("NtOpenProcess").Addr()
	ntCloseProc = ntdll.NewProc("NtClose").Addr()
}

// NtOpenProcess issues an NtOpenProcess syscall through ntdll.
func NtOpenProcess(handlePtr unsafe.Pointer, access uint32, objAttr unsafe.Pointer, clientId unsafe.Pointer) int32 {
	r1, _, _ := syscall.SyscallN(ntOpenProcessProc,
		uintptr(handlePtr),
		uintptr(access),
		uintptr(objAttr),
		uintptr(clientId),
	)
	return int32(r1)
}

// NtClose issues an NtClose syscall through ntdll.
func NtClose(handle uintptr) int32 {
	r1, _, _ := syscall.SyscallN(ntCloseProc, handle)
	return int32(r1)
}
