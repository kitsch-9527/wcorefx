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
