//go:build windows && 386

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
		{"Sizeof(MemoryBasicInformation)", unsafe.Sizeof(MemoryBasicInformation{}), 28},
		{"Offsetof(MemoryBasicInformation.RegionSize)", unsafe.Offsetof(MemoryBasicInformation{}.RegionSize), 12},
		{"Offsetof(MemoryBasicInformation.State)", unsafe.Offsetof(MemoryBasicInformation{}.State), 16},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}
