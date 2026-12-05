//go:build windows && 386

package memscan

// _OBJECT_ATTRIBUTES for 32-bit: no padding between fields.
// ULONG_PTR = 4 bytes, so fields are packed without 4-byte gaps.
type _OBJECT_ATTRIBUTES struct {
	Length                   uint32
	RootDirectory            uintptr // 4 bytes on 386
	ObjectName               uintptr // 4 bytes on 386
	Attributes               uint32
	SecurityDescriptor       uintptr // 4 bytes on 386
	SecurityQualityOfService uintptr // 4 bytes on 386
}

// _MEMORY_BASIC_INFORMATION for 32-bit: no PartitionId field.
// WoW64 translates 64-bit MBI to the older 32-bit format (28 bytes).
type _MEMORY_BASIC_INFORMATION struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}
