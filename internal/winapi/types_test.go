//go:build windows

package winapi

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// The structures that pass into a system call have the layout that the C
// compiler of Windows gives them.
func TestStructLayout(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(ProcessMemoryCounters)", unsafe.Sizeof(ProcessMemoryCounters{}), 40 + 6*unsafe.Sizeof(uintptr(0))},
		{"Offsetof(ProcessMemoryCounters.PeakWorkingSetSize)", unsafe.Offsetof(ProcessMemoryCounters{}.PeakWorkingSetSize), 8},
		{"Offsetof(ProcessMemoryCounters.PeakPagefileUsage)", unsafe.Offsetof(ProcessMemoryCounters{}.PeakPagefileUsage), 8 + 7*unsafe.Sizeof(uintptr(0))},

		{"Sizeof(IOCounters)", unsafe.Sizeof(IOCounters{}), 48},
		{"Offsetof(IOCounters.OtherTransferCount)", unsafe.Offsetof(IOCounters{}.OtherTransferCount), 40},

		{"Sizeof(UnicodeString)", unsafe.Sizeof(UnicodeString{}), 2 * unsafe.Sizeof(uintptr(0))},
		{"Offsetof(UnicodeString.Buffer)", unsafe.Offsetof(UnicodeString{}.Buffer), unsafe.Sizeof(uintptr(0))},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}

func TestUnicodeStringIn(t *testing.T) {
	// The string lies at 16 in the buffer.
	buffer := make([]byte, 32)
	units := []uint16{'h', 'i', 0}
	for i, unit := range units {
		binary.LittleEndian.PutUint16(buffer[16+2*i:], unit)
	}
	pointer := (*uint16)(unsafe.Pointer(&buffer[16]))

	tests := []struct {
		name   string
		string UnicodeString
		want   string
	}{
		{"no buffer", UnicodeString{Length: 4}, ""},
		{"no length", UnicodeString{Buffer: pointer}, ""},
		{"the string", UnicodeString{Length: 4, MaximumLength: 6, Buffer: pointer}, "hi"},
		{"a length beyond the buffer", UnicodeString{Length: 200, Buffer: pointer}, ""},
		{"an odd length", UnicodeString{Length: 3, Buffer: pointer}, "h"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.string.StringIn(buffer); got != tt.want {
				t.Errorf("StringIn() = %q, want %q", got, tt.want)
			}
		})
	}
}

// The structures of the system information have the layout that Windows
// lays out, which differs between 32-bit and 64-bit Windows where the
// structure holds a pointer.
func TestSystemInformationLayout(t *testing.T) {
	pointer := unsafe.Sizeof(uintptr(0))
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(SystemInfo)", unsafe.Sizeof(SystemInfo{}), 20 + 4*pointer},
		{"Offsetof(SystemInfo.NumberOfProcessors)", unsafe.Offsetof(SystemInfo{}.NumberOfProcessors), 16 + 3*pointer},

		{"Sizeof(MemoryStatusEx)", unsafe.Sizeof(MemoryStatusEx{}), 64},
		{"Offsetof(MemoryStatusEx.AvailableExtendedVirtual)", unsafe.Offsetof(MemoryStatusEx{}.AvailableExtendedVirtual), 56},

		{"Sizeof(PerformanceInformation)", unsafe.Sizeof(PerformanceInformation{}), 40 + 8*pointer},
		{"Offsetof(PerformanceInformation.HandleCount)", unsafe.Offsetof(PerformanceInformation{}.HandleCount), 8 + 9*pointer},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
