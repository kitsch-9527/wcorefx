//go:build (windows && amd64) || (windows && arm64)

package directsys

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// NtOpenProcess issues a direct NtOpenProcess syscall.
//   handlePtr: receives the process handle
//   access: desired access mask (e.g. PROCESS_VM_READ)
//   objAttr: pointer to OBJECT_ATTRIBUTES (can be zeroed with Length set)
//   clientId: pointer to CLIENT_ID (UniqueProcess = pid)
// Returns NTSTATUS (negative = error).
func NtOpenProcess(handlePtr unsafe.Pointer, access uint32, objAttr unsafe.Pointer, clientId unsafe.Pointer) int32

// NtClose issues a direct NtClose syscall.
func NtClose(handle uintptr) int32

func init() {
	ntOpenProcessCallno = resolveSyscallNo("NtOpenProcess")
	ntCloseCallno = resolveSyscallNo("NtClose")
}

// resolveSyscallNo extracts the syscall number from an ntdll stub function.
//
// Typical stub patterns:
//
//	mov r10, rcx; mov eax, SS#          → 4C 8B D1 B8 XX XX XX XX ...
//	mov eax, SS#; test byte ptr [...],1 → B8 XX XX XX XX F6 ...
//
// We search for the B8 (mov eax, imm32) opcode within the first 16 bytes.
//
// The ntdll stub address is in our own process memory, so ReadProcessMemory
// with CURRENT_PROCESS_HANDLE is the safe (vet-clean) way to read it.
func resolveSyscallNo(name string) uintptr {
	mod := windows.NewLazySystemDLL("ntdll.dll")
	proc := mod.NewProc(name)
	addr := proc.Addr()
	if addr == 0 {
		return 0
	}
	var buf [16]byte
	var nread uintptr
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), addr, &buf[0], uintptr(len(buf)), &nread); err != nil {
		return 0
	}
	for i := 0; i <= len(buf)-5; i++ {
		if buf[i] == 0xB8 {
			return uintptr(buf[i+1]) | uintptr(buf[i+2])<<8 | uintptr(buf[i+3])<<16 | uintptr(buf[i+4])<<24
		}
	}
	return 0
}
