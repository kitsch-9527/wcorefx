//go:build windows && 386

package memscan

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/directsys"
	"golang.org/x/sys/windows"
)

// MemoryRegion64 describes a memory block in a 64-bit process.
// Fields use uint64 to support addresses above 4 GB.
type MemoryRegion64 struct {
	BaseAddress       uint64
	RegionSize        uint64
	Protect           uint32
	AllocationProtect uint32
	State             uint32
	Type              uint32
}

// is64BitProcess checks whether the process with the given PID is a 64-bit process.
// Uses ProcessWow64Information (class 26):
//   - Returns false if query fails (32-bit OS or access denied)
//   - Returns false if ProcessWow64Information is non-zero (target is WoW64 = 32-bit)
//   - Returns true if ProcessWow64Information is 0 (target is native 64-bit)
func is64BitProcess(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var wow64Info uintptr
	err = windows.NtQueryInformationProcess(
		h,
		windows.ProcessWow64Information, // 26
		unsafe.Pointer(&wow64Info),
		uint32(unsafe.Sizeof(wow64Info)),
		nil,
	)
	if err != nil {
		return false
	}
	// wow64Info == 0 means the process is NOT a WoW64 process → it's native 64-bit
	return wow64Info == 0
}

// scanRegions64 enumerates committed memory regions in a process using
// 64-bit-aware abstractions. On 386/WoW64, the underlying NtQueryVirtualMemory
// dispatches through the WoW64 layer to the 64-bit kernel, so 64-bit target
// process memory below 4 GB is correctly queried.
//
// Addresses above 4 GB cannot be queried from 386 builds due to the 32-bit
// uintptr limitation in NtQueryVirtualMemory. This is a known limitation —
// most processes have all memory in the low 4 GB.
func scanRegions64(pid uint32, fn func(region MemoryRegion64) (bool, error)) error {
	var h uintptr
	cid := struct {
		UniqueProcess uint32
		UniqueThread  uint32
	}{UniqueProcess: pid}
	oa := struct {
		Length             uint32
		RootDirectory      uint32
		ObjectName         uint32
		Attributes         uint32
		SecurityDescriptor uint32
		SecurityQoS        uint32
	}{Length: 24}

	status := directsys.NtOpenProcess(
		unsafe.Pointer(&h),
		processQueryInformation|processVMRead,
		unsafe.Pointer(&oa),
		unsafe.Pointer(&cid),
	)
	if status < 0 {
		return fmt.Errorf("NtOpenProcess failed: err=0x%X", uint32(status))
	}
	defer directsys.NtClose(h)

	// On 386/WoW64, NtQueryVirtualMemory dispatches through WoW64 to the
	// 64-bit kernel. The address parameter is 32-bit (uintptr), limiting
	// queries to the low 4 GB of the address space.
	var addr uint64 = 0x10000
	const maxAddr uint64 = 0x7FFFFFFF

	// WoW64 translates MBI to the OLD 32-bit format (28 bytes, no PartitionId).
	// The _MEMORY_BASIC_INFORMATION struct includes PartitionId which misaligns
	// all subsequent fields on 386. We parse raw bytes with the correct layout.
	type mbi32 struct {
		BaseAddress       uint32
		AllocationBase    uint32
		AllocationProtect uint32
		RegionSize        uint32
		State             uint32
		Protect           uint32
		Type              uint32
	}

	for addr < maxAddr {
		var raw [28]byte
		status := directsys.NtQueryVirtualMemory(
			h,
			uintptr(addr),
			unsafe.Pointer(&raw[0]),
			uintptr(len(raw)),
		)
		if status < 0 {
			break
		}

		p := (*mbi32)(unsafe.Pointer(&raw[0]))
		if p.State == MemCommit &&
			p.Protect&PageGuard == 0 &&
			p.Protect&PageNoAccess == 0 {

			cont, err := fn(MemoryRegion64{
				BaseAddress:       uint64(p.BaseAddress),
				RegionSize:        uint64(p.RegionSize),
				Protect:           p.Protect,
				AllocationProtect: p.AllocationProtect,
				State:             p.State,
				Type:              p.Type,
			})
			if err != nil {
				return err
			}
			if !cont {
				break
			}
		}

		nextAddr := uint64(p.BaseAddress) + uint64(p.RegionSize)
		if nextAddr <= addr || nextAddr >= maxAddr {
			break
		}
		addr = nextAddr
	}

	return nil
}
