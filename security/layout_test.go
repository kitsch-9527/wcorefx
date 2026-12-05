//go:build windows

package security

import (
	"runtime"
	"testing"
	"unsafe"
)

// The structures that Windows fills have the layout of the C compiler of the
// architecture that the program runs on.
func TestStructureLayout(t *testing.T) {
	pointer := unsafe.Sizeof(uintptr(0))
	tests := []struct {
		name string
		got  uintptr
		arch string
		want uintptr
	}{
		{"Sizeof(cryptDataBlob)", unsafe.Sizeof(cryptDataBlob{}), "any", 4 + pointer},
		{"Sizeof(cryptAlgorithmIdentifier)", unsafe.Sizeof(cryptAlgorithmIdentifier{}), "any", 4 + 2*pointer},
		{"Sizeof(cryptAttributes)", unsafe.Sizeof(cryptAttributes{}), "any", 4 + pointer},
		{"Sizeof(cmsgSignerInfo)", unsafe.Sizeof(cmsgSignerInfo{}), "386", 68},
		{"Sizeof(cmsgSignerInfo)", unsafe.Sizeof(cmsgSignerInfo{}), "amd64", 136},
		{"Offsetof(cmsgSignerInfo.UnauthAttrs)", unsafe.Offsetof(cmsgSignerInfo{}.UnauthAttrs), "386", 60},
		{"Offsetof(cmsgSignerInfo.UnauthAttrs)", unsafe.Offsetof(cmsgSignerInfo{}.UnauthAttrs), "amd64", 120},
	}
	for _, tt := range tests {
		if tt.arch != "any" && tt.arch != runtime.GOARCH {
			continue
		}
		if tt.got != tt.want {
			t.Errorf("%s = %d on %s, want %d", tt.name, tt.got, runtime.GOARCH, tt.want)
		}
	}
}
