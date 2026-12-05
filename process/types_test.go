//go:build windows

package process

import (
	"testing"
	"unsafe"
)

func TestPeb32StructSizes(t *testing.T) {
	tests := []struct {
		name     string
		size     uintptr
		expected uintptr
	}{
		{"processBasicInformation32", unsafe.Sizeof(processBasicInformation32{}), 24},
		{"processEnvironmentBlock32", unsafe.Sizeof(processEnvironmentBlock32{}), 20},
		{"rtlUserProcessParameters32", unsafe.Sizeof(rtlUserProcessParameters32{}), 76},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.size != tt.expected {
				t.Errorf("sizeof(%s) = %d, want %d", tt.name, tt.size, tt.expected)
			}
		})
	}
}

func TestPeb64StructSizes(t *testing.T) {
	tests := []struct {
		name     string
		size     uintptr
		expected uintptr
	}{
		{"processBasicInformation64", unsafe.Sizeof(processBasicInformation64{}), 48},
		{"processEnvironmentBlock64", unsafe.Sizeof(processEnvironmentBlock64{}), 40},
		{"rtlUserProcessParameters64", unsafe.Sizeof(rtlUserProcessParameters64{}), 136},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.size != tt.expected {
				t.Errorf("sizeof(%s) = %d, want %d", tt.name, tt.size, tt.expected)
			}
		})
	}
}
