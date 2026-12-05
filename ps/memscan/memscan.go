//go:build windows

package memscan

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/directsys"
)

// MemoryRegion describes a memory block in a process.
type MemoryRegion struct {
	BaseAddress       uintptr
	RegionSize        uintptr
	Protect           uint32
	AllocationProtect uint32
	State             uint32
	Type              uint32
}

const (
	MemCommit  = 0x1000
	MemReserve = 0x2000
	MemFree    = 0x10000
)

const (
	PageGuard            = 0x100
	PageNoAccess         = 0x01
	PageReadwrite        = 0x04
	PageExecuteReadwrite = 0x40
)

type Protect uint32

const (
	ProtectNoAccess         Protect = 0x01
	ProtectReadonly         Protect = 0x02
	ProtectReadWrite        Protect = 0x04
	ProtectWriteCopy        Protect = 0x08
	ProtectExecute          Protect = 0x10
	ProtectExecuteRead      Protect = 0x20
	ProtectExecuteReadWrite Protect = 0x40
	ProtectExecuteWriteCopy Protect = 0x80
	ProtectGuard            Protect = 0x100
)

func (p Protect) HasExecute() bool { return p&0xF0 != 0 }
func (p Protect) HasWrite() bool   { return p&0xCC != 0 }
func (p Protect) IsWX() bool       { return p.HasExecute() && p.HasWrite() }

// Windows native structure layouts for direct syscalls (no <windows.h> dependency).
// _CLIENT_ID uses uintptr which adapts to both 386 (4 bytes) and amd64 (8 bytes).
// _OBJECT_ATTRIBUTES and _MEMORY_BASIC_INFORMATION are in arch-specific files
// because their padding/field layout differs between 386 and amd64.
type _CLIENT_ID struct {
	UniqueProcess uintptr
	UniqueThread  uintptr
}

const (
	processQueryInformation = 0x0400
	processVMRead           = 0x0010
)

// ScanRegions enumerates committed memory regions via direct syscalls.
func ScanRegions(pid uint32, fn func(region MemoryRegion) (bool, error)) error {
	var h uintptr
	cid := _CLIENT_ID{UniqueProcess: uintptr(pid)}
	oa := _OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(_OBJECT_ATTRIBUTES{}))}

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

	addr := uintptr(0x10000)
	maxAddr := defaultMaxAddr

	for addr < maxAddr {
		var mbi _MEMORY_BASIC_INFORMATION
		status := directsys.NtQueryVirtualMemory(h, addr, unsafe.Pointer(&mbi), unsafe.Sizeof(mbi))
		if status < 0 {
			break
		}

		if mbi.State == MemCommit &&
			mbi.Protect&PageGuard == 0 &&
			mbi.Protect&PageNoAccess == 0 {

			cont, err := fn(MemoryRegion{
				BaseAddress:       mbi.BaseAddress,
				RegionSize:        mbi.RegionSize,
				Protect:           mbi.Protect,
				AllocationProtect: mbi.AllocationProtect,
				State:             mbi.State,
				Type:              mbi.Type,
			})
			if err != nil {
				return err
			}
			if !cont {
				break
			}
		}

		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if nextAddr <= addr || nextAddr >= maxAddr {
			break
		}
		addr = nextAddr
	}

	return nil
}

// ReadRegion reads memory contents via direct syscalls.
func ReadRegion(pid uint32, region MemoryRegion) ([]byte, error) {
	if region.State != MemCommit {
		return nil, fmt.Errorf("region is not committed (state=0x%x)", region.State)
	}
	if region.Protect&PageGuard != 0 {
		return nil, fmt.Errorf("region is a guard page")
	}
	if region.Protect&PageNoAccess != 0 {
		return nil, fmt.Errorf("region has no access")
	}
	if region.RegionSize == 0 {
		return nil, fmt.Errorf("region has zero size")
	}

	buf := make([]byte, region.RegionSize)
	nread, err := readProcessMemory(pid, region.BaseAddress, buf)
	if err != nil {
		return nil, err
	}
	return buf[:nread], nil
}

// ReadProcessMemory reads arbitrary process memory via direct syscalls.
func ReadProcessMemory(pid uint32, address uintptr, size uintptr) ([]byte, error) {
	if size == 0 {
		return nil, fmt.Errorf("size must be greater than 0")
	}

	buf := make([]byte, size)
	nread, err := readProcessMemory(pid, address, buf)
	if err != nil {
		return nil, err
	}
	return buf[:nread], nil
}

// readProcessMemory opens a handle, reads memory, and closes the handle.
func readProcessMemory(pid uint32, address uintptr, buf []byte) (int, error) {
	var h uintptr
	cid := _CLIENT_ID{UniqueProcess: uintptr(pid)}
	oa := _OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(_OBJECT_ATTRIBUTES{}))}

	status := directsys.NtOpenProcess(
		unsafe.Pointer(&h),
		processVMRead,
		unsafe.Pointer(&oa),
		unsafe.Pointer(&cid),
	)
	if status < 0 {
		return 0, fmt.Errorf("NtOpenProcess failed: err=0x%X", uint32(status))
	}
	defer directsys.NtClose(h)

	var bytesRead uintptr
	status = directsys.NtReadVirtualMemory(
		h,
		address,
		unsafe.Pointer(&buf[0]),
		uintptr(len(buf)),
		unsafe.Pointer(&bytesRead),
	)
	if status < 0 {
		return 0, fmt.Errorf("NtReadVirtualMemory failed: err=0x%X", uint32(status))
	}

	return int(bytesRead), nil
}
