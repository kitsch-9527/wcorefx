//go:build (windows && amd64) || (windows && arm64)

package memscan

// _OBJECT_ATTRIBUTES for 64-bit: has padding fields to match 64-bit alignment.
type _OBJECT_ATTRIBUTES struct {
	Length                   uint32
	_                        uint32 // padding
	RootDirectory            uintptr
	ObjectName               uintptr
	Attributes               uint32
	_                        uint32 // padding
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

// _MEMORY_BASIC_INFORMATION for 64-bit: includes PartitionId field.
type _MEMORY_BASIC_INFORMATION struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionId       uint16
	_                 uint16 // padding
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}
