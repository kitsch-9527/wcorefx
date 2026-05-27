//go:build windows

package ps

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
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

// Memory region state constants.
const (
	MemCommit  = 0x1000
	MemReserve = 0x2000
	MemFree    = 0x10000
)

// Memory page protection constants.
const (
	PageGuard            = 0x100
	PageNoAccess         = 0x01
	PageReadwrite        = 0x04
	PageExecuteReadwrite = 0x40
)

// Protect is a typed representation of memory page protection flags.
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

// HasExecute returns true if the protection allows execution.
func (p Protect) HasExecute() bool { return p&0xF0 != 0 }

// HasWrite returns true if the protection allows writing.
func (p Protect) HasWrite() bool { return p&0xCC != 0 }

// IsWX returns true if both write and execute are allowed (W^X violation).
func (p Protect) IsWX() bool { return p.HasExecute() && p.HasWrite() }

// ScanRegions iterates over all committed, readable memory regions of a process.
// For each region, fn is called. If fn returns false, scanning stops.
func ScanRegions(pid uint32, fn func(region MemoryRegion) (bool, error)) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	var si nttypes.SystemInfo
	winapi.ProcGetNativeSystemInfo.Call(
		uintptr(unsafe.Pointer(&si)),
	)

	addr := si.LpMinimumApplicationAddress
	maxAddr := uintptr(si.LpMaximumApplicationAddress)

	for {
		var mbi nttypes.MemoryBasicInformation
		err := winapi.ProcVirtualQueryEx.Call(
			uintptr(h),
			addr,
			uintptr(unsafe.Pointer(&mbi)),
			uintptr(unsafe.Sizeof(mbi)),
		)
		if err != nil {
			// VirtualQueryEx returns an error when there are no more regions to query.
			break
		}

		// Skip free, reserved, guard, and no-access regions.
		if mbi.State == MemCommit &&
			mbi.Protect&PageGuard == 0 &&
			mbi.Protect&PageNoAccess == 0 {

			region := MemoryRegion{
				BaseAddress:       mbi.BaseAddress,
				RegionSize:        mbi.RegionSize,
				Protect:           mbi.Protect,
				AllocationProtect: mbi.AllocationProtect,
				State:             mbi.State,
				Type:              mbi.Type,
			}

			cont, err := fn(region)
			if err != nil {
				return err
			}
			if !cont {
				break
			}
		}

		// Advance to the next region.
		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if nextAddr <= addr || nextAddr >= maxAddr {
			break
		}
		addr = nextAddr
	}

	return nil
}

// ReadRegion reads the memory contents of a given region.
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

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	buf := make([]byte, region.RegionSize)
	var bytesRead uintptr
	_, err = winapi.ProcNtReadVirtualMemory.CallRet(
		uintptr(h),
		region.BaseAddress,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(region.RegionSize),
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if err != nil {
		return nil, fmt.Errorf("NtReadVirtualMemory failed: %w", err)
	}

	return buf[:bytesRead], nil
}

// ReadProcessMemory reads arbitrary memory from a process at the given address.
func ReadProcessMemory(pid uint32, address uintptr, size uintptr) ([]byte, error) {
	if size == 0 {
		return nil, fmt.Errorf("size must be greater than 0")
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	buf := make([]byte, size)
	var bytesRead uintptr
	_, err = winapi.ProcNtReadVirtualMemory.CallRet(
		uintptr(h),
		address,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size),
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if err != nil {
		return nil, fmt.Errorf("NtReadVirtualMemory failed: %w", err)
	}

	return buf[:bytesRead], nil
}
