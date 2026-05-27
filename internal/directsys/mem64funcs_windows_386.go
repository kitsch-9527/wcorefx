//go:build windows && 386

package directsys

import (
	"syscall"
	"unsafe"
)

// MEMORY_BASIC_INFORMATION64 is the 64-bit process memory information struct.
// Matches the x64 layout where all pointer-sized fields are 8 bytes.
// Note: On 386 builds under WoW64, NtQueryVirtualMemory dispatches through
// WoW64 which returns a 64-bit MBI. However the 32-bit NtQueryVirtualMemory
// wrapper only supports the 32-bit MEMORY_BASIC_INFORMATION (32-bit pointers).
// This 64-bit struct is defined for potential future use with a direct
// 64-bit query mechanism.
type MEMORY_BASIC_INFORMATION64 struct {
	BaseAddress       uint64
	AllocationBase    uint64
	AllocationProtect uint32
	_                 uint32 // padding for 8-byte alignment
	RegionSize        uint64
	State             uint32
	Protect           uint32
	Type              uint32
	_                 uint32 // padding
}

// NtReadVirtualMemory64 reads process memory at a 64-bit address.
// Uses NtWow64ReadVirtualMemory64 — the native WoW64 API that properly
// handles the 32-bit→64-bit transition including GS/TEB setup.
// This does NOT use Heaven's Gate (which would crash on GS-using functions).
func NtReadVirtualMemory64(handle uintptr, addr uint64, buf unsafe.Pointer, size uintptr, bytesRead *uintptr) int32 {
	ensureWow64Procs()
	if _wow64ReadProc == 0 {
		return -1 // STATUS_UNSUCCESSFUL
	}

	var br uint64
	r1, _, _ := syscall.SyscallN(_wow64ReadProc,
		handle,
		uintptr(addr), uintptr(addr>>32), // 64-bit address as low+high dwords
		uintptr(buf),
		uintptr(size), 0,
		uintptr(unsafe.Pointer(&br)),
	)
	if bytesRead != nil {
		*bytesRead = uintptr(br)
	}
	return int32(r1)
}

// NtQueryVirtualMemory64 queries virtual memory at a 64-bit address.
//
// On 386/WoW64, the 32-bit NtQueryVirtualMemory dispatches through the WoW64
// layer to the 64-bit Windows kernel. This works correctly for 64-bit target
// processes, but the address parameter is limited to 32-bit (uintptr).
// For most practical scenarios, target process memory is below 4 GB.
//
// If the address is below 4 GB, this forwards to the 32-bit NtQueryVirtualMemory
// (which dispatches through WoW64 correctly). For addresses above 4 GB,
// a proper 64-bit query mechanism would be needed (requiring kernel-level GS base
// setup, which is not available from user mode).
func NtQueryVirtualMemory64(handle uintptr, addr uint64, mbiBuf unsafe.Pointer, mbiSize uintptr) int32 {
	// For addresses below 4 GB, use the 32-bit NtQueryVirtualMemory.
	// Under WoW64, the 32-bit ntdll dispatches this to the 64-bit kernel,
	// so it correctly queries 64-bit target processes.
	if addr <= 0xFFFFFFFF {
		return NtQueryVirtualMemory(handle, uintptr(addr), mbiBuf, mbiSize)
	}

	// For addresses above 4 GB, we cannot query via 32-bit API.
	// This is a known limitation of the 386/WoW64 build.
	return -1 // STATUS_UNSUCCESSFUL
}
