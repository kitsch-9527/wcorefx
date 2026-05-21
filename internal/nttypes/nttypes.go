//go:build windows

// Package nttypes provides shared NT kernel / PSAPI struct definitions
// that are used across multiple wcorefx packages.
//
// All types are raw C-struct mirrors (same layout as their Windows.h
// counterparts) with no attached behaviour. Package-specific accessor
// or conversion logic lives in the consuming package.
package nttypes

// UnicodeString corresponds to the NT UNICODE_STRING structure.
type UnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

// ProcessMemoryCounters corresponds to the PSAPI PROCESS_MEMORY_COUNTERS structure.
type ProcessMemoryCounters struct {
	CB                         uint32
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

// MemoryBasicInformation corresponds to the NT MEMORY_BASIC_INFORMATION structure.
type MemoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionId       uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

// SystemInfo corresponds to the kernel32 SYSTEM_INFO structure.
type SystemInfo struct {
	WProcessorArchitecture      uint16
	WReserved                   uint16
	DwPageSize                  uint32
	LpMinimumApplicationAddress uintptr
	LpMaximumApplicationAddress uintptr
	DwActiveProcessorMask       uintptr
	DwNumberOfProcessors        uint32
	DwProcessorType             uint32
	DwAllocationGranularity     uint32
	WProcessorLevel             uint16
	WProcessorRevision          uint16
}
