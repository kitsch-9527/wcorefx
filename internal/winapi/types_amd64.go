//go:build windows && amd64

package winapi

// MemoryBasicInformation mirrors the Win32 MEMORY_BASIC_INFORMATION
// structure of a 64-bit process.
type MemoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionID       uint16
	_                 uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}
