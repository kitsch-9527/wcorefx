//go:build windows

package winapi

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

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
		{"Sizeof(SystemInfo)", unsafe.Sizeof(SystemInfo{}), 24 + 3*pointer},
		{"Offsetof(SystemInfo.NumberOfProcessors)", unsafe.Offsetof(SystemInfo{}.NumberOfProcessors), 8 + 3*pointer},

		{"Sizeof(MemoryStatusEx)", unsafe.Sizeof(MemoryStatusEx{}), 64},
		{"Offsetof(MemoryStatusEx.AvailableExtendedVirtual)", unsafe.Offsetof(MemoryStatusEx{}.AvailableExtendedVirtual), 56},

		// Size, ten pointers and three 32-bit counts, with the padding
		// that the width of a pointer needs.
		{"Sizeof(PerformanceInformation)", unsafe.Sizeof(PerformanceInformation{}), (4 + 10*pointer + 12 + pointer - 4 + pointer - 1) &^ (pointer - 1)},
		{"Offsetof(PerformanceInformation.HandleCount)", unsafe.Offsetof(PerformanceInformation{}.HandleCount), 4 + 10*pointer + pointer - 4},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
