//go:build windows && 386

package winapi

// MemoryBasicInformation mirrors the Win32 MEMORY_BASIC_INFORMATION
// structure of a 32-bit process, which has no PartitionId field.
type MemoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}
