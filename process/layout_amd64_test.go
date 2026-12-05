//go:build windows && amd64

package process

import (
	"testing"
	"unsafe"
)

// The structures that the calls of a 64-bit process take have the layout of
// a 64-bit process.
func TestLayout(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(unicodeString)", unsafe.Sizeof(unicodeString{}), 16},
		{"Offsetof(unicodeString.Buffer)", unsafe.Offsetof(unicodeString{}.Buffer), 8},

		{"Sizeof(processMemoryCounters)", unsafe.Sizeof(processMemoryCounters{}), 72},
		{"Offsetof(processMemoryCounters.PeakWorkingSetSize)", unsafe.Offsetof(processMemoryCounters{}.PeakWorkingSetSize), 16},

		{"Sizeof(memoryBasicInformation)", unsafe.Sizeof(memoryBasicInformation{}), 48},
		{"Offsetof(memoryBasicInformation.PartitionID)", unsafe.Offsetof(memoryBasicInformation{}.PartitionID), 20},
		{"Offsetof(memoryBasicInformation.RegionSize)", unsafe.Offsetof(memoryBasicInformation{}.RegionSize), 24},
		{"Offsetof(memoryBasicInformation.State)", unsafe.Offsetof(memoryBasicInformation{}.State), 32},

		{"Sizeof(systemHandleTableEntryInfoEx)", unsafe.Sizeof(systemHandleTableEntryInfoEx{}), 40},
		{"Offsetof(systemHandleTableEntryInfoEx.GrantedAccess)", unsafe.Offsetof(systemHandleTableEntryInfoEx{}.GrantedAccess), 24},
		{"Offsetof(systemHandleTableEntryInfoEx.ObjectTypeIndex)", unsafe.Offsetof(systemHandleTableEntryInfoEx{}.ObjectTypeIndex), 30},
		{"Sizeof(systemHandleInformationEx)", unsafe.Sizeof(systemHandleInformationEx{}), 56},
		{"Offsetof(systemHandleInformationEx.Handles)", unsafe.Offsetof(systemHandleInformationEx{}.Handles), 16},

		{"Sizeof(systemProcessInfo)", unsafe.Sizeof(systemProcessInfo{}), 256},
		{"Offsetof(systemProcessInfo.ImageName)", unsafe.Offsetof(systemProcessInfo{}.ImageName), 0x38},
		{"Offsetof(systemProcessInfo.BasePriority)", unsafe.Offsetof(systemProcessInfo{}.BasePriority), 0x48},
		{"Offsetof(systemProcessInfo.UniqueProcessID)", unsafe.Offsetof(systemProcessInfo{}.UniqueProcessID), 0x50},
		{"Offsetof(systemProcessInfo.InheritedFromUniqueProcessID)", unsafe.Offsetof(systemProcessInfo{}.InheritedFromUniqueProcessID), 0x58},
		{"Offsetof(systemProcessInfo.HandleCount)", unsafe.Offsetof(systemProcessInfo{}.HandleCount), 0x60},
		{"Offsetof(systemProcessInfo.SessionID)", unsafe.Offsetof(systemProcessInfo{}.SessionID), 0x64},
		{"Offsetof(systemProcessInfo.UniqueProcessKey)", unsafe.Offsetof(systemProcessInfo{}.UniqueProcessKey), 0x68},
		{"Offsetof(systemProcessInfo.PageFaultCount)", unsafe.Offsetof(systemProcessInfo{}.PageFaultCount), 0x80},
		{"Offsetof(systemProcessInfo.PeakWorkingSetSize)", unsafe.Offsetof(systemProcessInfo{}.PeakWorkingSetSize), 0x88},
		{"Offsetof(systemProcessInfo.PrivatePageCount)", unsafe.Offsetof(systemProcessInfo{}.PrivatePageCount), 0xc8},
		{"Offsetof(systemProcessInfo.ReadOperationCount)", unsafe.Offsetof(systemProcessInfo{}.ReadOperationCount), 0xd0},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
