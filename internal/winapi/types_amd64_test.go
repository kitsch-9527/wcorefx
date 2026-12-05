//go:build windows && amd64

package winapi

import (
	"testing"
	"unsafe"
)

// The structures that pass into a system call have the layout that the C
// compiler of Windows gives them for a 64-bit process.
func TestStructLayout(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(UnicodeString)", unsafe.Sizeof(UnicodeString{}), 16},
		{"Offsetof(UnicodeString.Buffer)", unsafe.Offsetof(UnicodeString{}.Buffer), 8},

		{"Sizeof(ProcessMemoryCounters)", unsafe.Sizeof(ProcessMemoryCounters{}), 72},
		{"Offsetof(ProcessMemoryCounters.PeakWorkingSetSize)", unsafe.Offsetof(ProcessMemoryCounters{}.PeakWorkingSetSize), 8},
		{"Offsetof(ProcessMemoryCounters.PeakPagefileUsage)", unsafe.Offsetof(ProcessMemoryCounters{}.PeakPagefileUsage), 64},

		{"Sizeof(IOCounters)", unsafe.Sizeof(IOCounters{}), 48},
		{"Offsetof(IOCounters.OtherTransferCount)", unsafe.Offsetof(IOCounters{}.OtherTransferCount), 40},

		{"Sizeof(SystemInfo)", unsafe.Sizeof(SystemInfo{}), 48},
		{"Offsetof(SystemInfo.NumberOfProcessors)", unsafe.Offsetof(SystemInfo{}.NumberOfProcessors), 32},

		{"Sizeof(MemoryStatusEx)", unsafe.Sizeof(MemoryStatusEx{}), 64},
		{"Offsetof(MemoryStatusEx.AvailableExtendedVirtual)", unsafe.Offsetof(MemoryStatusEx{}.AvailableExtendedVirtual), 56},

		{"Sizeof(PerformanceInformation)", unsafe.Sizeof(PerformanceInformation{}), 104},
		{"Offsetof(PerformanceInformation.HandleCount)", unsafe.Offsetof(PerformanceInformation{}.HandleCount), 88},

		{"Sizeof(MemoryBasicInformation)", unsafe.Sizeof(MemoryBasicInformation{}), 48},
		{"Offsetof(MemoryBasicInformation.PartitionID)", unsafe.Offsetof(MemoryBasicInformation{}.PartitionID), 20},
		{"Offsetof(MemoryBasicInformation.RegionSize)", unsafe.Offsetof(MemoryBasicInformation{}.RegionSize), 24},
		{"Offsetof(MemoryBasicInformation.State)", unsafe.Offsetof(MemoryBasicInformation{}.State), 32},

		{"Sizeof(ObjectAttributes)", unsafe.Sizeof(ObjectAttributes{}), 48},
		{"Offsetof(ObjectAttributes.ObjectName)", unsafe.Offsetof(ObjectAttributes{}.ObjectName), 16},
		{"Offsetof(ObjectAttributes.SecurityDescriptor)", unsafe.Offsetof(ObjectAttributes{}.SecurityDescriptor), 32},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
