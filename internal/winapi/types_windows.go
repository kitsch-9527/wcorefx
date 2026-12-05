//go:build windows

package winapi

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// The structures that the procedures of syscall_windows.go take and fill.
// Each has the layout that Windows lays out, which the tests of the
// packages that use it assert with unsafe.Sizeof and unsafe.Offsetof.

// Handle and HWND are the handles that a procedure of Windows takes.
type (
	Handle = windows.Handle
	HWND   = windows.HWND
)

// NTStatus is the status that a procedure of ntdll returns. A status with
// the highest bit set reports a failure, and the mksyscall wrapper returns
// it as an error.
type NTStatus = windows.NTStatus

// ProcessMemoryCounters mirrors the Win32 PROCESS_MEMORY_COUNTERS structure.
type ProcessMemoryCounters struct {
	Size                       uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// IOCounters mirrors the Win32 IO_COUNTERS structure.
type IOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

// UnicodeString mirrors the NT UNICODE_STRING structure. Length and
// MaximumLength count bytes.
type UnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

// StringIn returns the string that u names in buffer, or the empty string
// when u names none. The string lies behind the structure in the buffer that
// Windows returned, and u can point anywhere after a corrupt read.
func (u UnicodeString) StringIn(buffer []byte) string {
	if u.Buffer == nil || u.Length == 0 || len(buffer) == 0 {
		return ""
	}
	start := uintptr(unsafe.Pointer(u.Buffer))
	base := uintptr(unsafe.Pointer(&buffer[0]))
	if start < base {
		return ""
	}
	offset := start - base
	if offset > uintptr(len(buffer)) || uintptr(u.Length) > uintptr(len(buffer))-offset {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice(u.Buffer, int(u.Length)/2))
}
