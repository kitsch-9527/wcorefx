//go:build windows && 386

package winapi

import (
	"testing"
	"unsafe"
)

// The structures that pass into a system call have the layout that the C
// compiler of Windows gives them for a 32-bit process.
func TestStructLayout(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(UnicodeString)", unsafe.Sizeof(UnicodeString{}), 8},
		{"Offsetof(UnicodeString.Buffer)", unsafe.Offsetof(UnicodeString{}.Buffer), 4},

		{"Sizeof(ProcessMemoryCounters)", unsafe.Sizeof(ProcessMemoryCounters{}), 40},
		{"Offsetof(ProcessMemoryCounters.PeakWorkingSetSize)", unsafe.Offsetof(ProcessMemoryCounters{}.PeakWorkingSetSize), 8},
		{"Offsetof(ProcessMemoryCounters.PeakPagefileUsage)", unsafe.Offsetof(ProcessMemoryCounters{}.PeakPagefileUsage), 36},

		{"Sizeof(IOCounters)", unsafe.Sizeof(IOCounters{}), 48},
		{"Offsetof(IOCounters.OtherTransferCount)", unsafe.Offsetof(IOCounters{}.OtherTransferCount), 40},

		{"Sizeof(SystemInfo)", unsafe.Sizeof(SystemInfo{}), 36},
		{"Offsetof(SystemInfo.NumberOfProcessors)", unsafe.Offsetof(SystemInfo{}.NumberOfProcessors), 20},

		{"Sizeof(MemoryStatusEx)", unsafe.Sizeof(MemoryStatusEx{}), 64},
		{"Offsetof(MemoryStatusEx.AvailableExtendedVirtual)", unsafe.Offsetof(MemoryStatusEx{}.AvailableExtendedVirtual), 56},

		{"Sizeof(PerformanceInformation)", unsafe.Sizeof(PerformanceInformation{}), 56},
		{"Offsetof(PerformanceInformation.HandleCount)", unsafe.Offsetof(PerformanceInformation{}.HandleCount), 44},

		{"Sizeof(MemoryBasicInformation)", unsafe.Sizeof(MemoryBasicInformation{}), 28},
		{"Offsetof(MemoryBasicInformation.RegionSize)", unsafe.Offsetof(MemoryBasicInformation{}.RegionSize), 12},
		{"Offsetof(MemoryBasicInformation.State)", unsafe.Offsetof(MemoryBasicInformation{}.State), 16},

		{"Sizeof(ObjectAttributes)", unsafe.Sizeof(ObjectAttributes{}), 24},
		{"Offsetof(ObjectAttributes.ObjectName)", unsafe.Offsetof(ObjectAttributes{}.ObjectName), 8},
		{"Offsetof(ObjectAttributes.SecurityDescriptor)", unsafe.Offsetof(ObjectAttributes{}.SecurityDescriptor), 16},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
