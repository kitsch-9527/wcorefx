//go:build windows && amd64

package winapi

import (
	"testing"
	"unsafe"
)

func TestMemoryBasicInformationLayout(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(MemoryBasicInformation)", unsafe.Sizeof(MemoryBasicInformation{}), 48},
		{"Offsetof(MemoryBasicInformation.PartitionID)", unsafe.Offsetof(MemoryBasicInformation{}.PartitionID), 20},
		{"Offsetof(MemoryBasicInformation.RegionSize)", unsafe.Offsetof(MemoryBasicInformation{}.RegionSize), 24},
		{"Offsetof(MemoryBasicInformation.State)", unsafe.Offsetof(MemoryBasicInformation{}.State), 32},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
