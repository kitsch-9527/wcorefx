//go:build windows && 386

package process

import (
	"testing"
	"unsafe"
)

// The structures that the calls of a 32-bit process take have the layout of
// a 32-bit process. The fields of the process information follow each other
// without a gap.
func TestLayout(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(processBasicInformation32)", unsafe.Sizeof(processBasicInformation32{}), 24},
		{"Offsetof(processBasicInformation32.PebBaseAddress)", unsafe.Offsetof(processBasicInformation32{}.PebBaseAddress), 0x04},
		{"Offsetof(processBasicInformation32.UniqueProcessID)", unsafe.Offsetof(processBasicInformation32{}.UniqueProcessID), 0x10},

		{"Sizeof(unicodeString)", unsafe.Sizeof(unicodeString{}), 8},
		{"Offsetof(unicodeString.Buffer)", unsafe.Offsetof(unicodeString{}.Buffer), 4},

		{"Sizeof(processMemoryCounters)", unsafe.Sizeof(processMemoryCounters{}), 40},
		{"Offsetof(processMemoryCounters.PeakWorkingSetSize)", unsafe.Offsetof(processMemoryCounters{}.PeakWorkingSetSize), 8},

		{"Sizeof(memoryBasicInformation)", unsafe.Sizeof(memoryBasicInformation{}), 28},
		{"Offsetof(memoryBasicInformation.RegionSize)", unsafe.Offsetof(memoryBasicInformation{}.RegionSize), 12},
		{"Offsetof(memoryBasicInformation.State)", unsafe.Offsetof(memoryBasicInformation{}.State), 16},

		{"Sizeof(systemHandleTableEntryInfoEx)", unsafe.Sizeof(systemHandleTableEntryInfoEx{}), 28},
		{"Offsetof(systemHandleTableEntryInfoEx.GrantedAccess)", unsafe.Offsetof(systemHandleTableEntryInfoEx{}.GrantedAccess), 12},
		{"Offsetof(systemHandleTableEntryInfoEx.ObjectTypeIndex)", unsafe.Offsetof(systemHandleTableEntryInfoEx{}.ObjectTypeIndex), 18},
		{"Sizeof(systemHandleInformationEx)", unsafe.Sizeof(systemHandleInformationEx{}), 36},
		{"Offsetof(systemHandleInformationEx.Handles)", unsafe.Offsetof(systemHandleInformationEx{}.Handles), 8},

		{"Sizeof(systemProcessInfo)", unsafe.Sizeof(systemProcessInfo{}), 184},
		{"Offsetof(systemProcessInfo.ImageName)", unsafe.Offsetof(systemProcessInfo{}.ImageName), 0x38},
		{"Offsetof(systemProcessInfo.BasePriority)", unsafe.Offsetof(systemProcessInfo{}.BasePriority), 0x40},
		{"Offsetof(systemProcessInfo.UniqueProcessID)", unsafe.Offsetof(systemProcessInfo{}.UniqueProcessID), 0x44},
		{"Offsetof(systemProcessInfo.InheritedFromUniqueProcessID)", unsafe.Offsetof(systemProcessInfo{}.InheritedFromUniqueProcessID), 0x48},
		{"Offsetof(systemProcessInfo.HandleCount)", unsafe.Offsetof(systemProcessInfo{}.HandleCount), 0x4c},
		{"Offsetof(systemProcessInfo.SessionID)", unsafe.Offsetof(systemProcessInfo{}.SessionID), 0x50},
		{"Offsetof(systemProcessInfo.UniqueProcessKey)", unsafe.Offsetof(systemProcessInfo{}.UniqueProcessKey), 0x54},
		{"Offsetof(systemProcessInfo.PageFaultCount)", unsafe.Offsetof(systemProcessInfo{}.PageFaultCount), 0x60},
		{"Offsetof(systemProcessInfo.PeakWorkingSetSize)", unsafe.Offsetof(systemProcessInfo{}.PeakWorkingSetSize), 0x64},
		{"Offsetof(systemProcessInfo.PrivatePageCount)", unsafe.Offsetof(systemProcessInfo{}.PrivatePageCount), 0x84},
		{"Offsetof(systemProcessInfo.ReadOperationCount)", unsafe.Offsetof(systemProcessInfo{}.ReadOperationCount), 0x88},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
