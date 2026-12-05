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
	// The sizes for each architecture, in bytes.
	type sizes struct {
		blob        uintptr
		algorithm   uintptr
		attributes  uintptr
		signerInfo  uintptr
		unauthAttrs uintptr
	}
	byArch := map[string]sizes{
		"386":   {blob: 8, algorithm: 12, attributes: 8, signerInfo: 68, unauthAttrs: 60},
		"amd64": {blob: 16, algorithm: 24, attributes: 16, signerInfo: 136, unauthAttrs: 120},
	}
	want, ok := byArch[runtime.GOARCH]
	if !ok {
		t.Skipf("no sizes for %s", runtime.GOARCH)
	}

	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(cryptDataBlob)", unsafe.Sizeof(cryptDataBlob{}), want.blob},
		{"Sizeof(cryptAlgorithmIdentifier)", unsafe.Sizeof(cryptAlgorithmIdentifier{}), want.algorithm},
		{"Sizeof(cryptAttributes)", unsafe.Sizeof(cryptAttributes{}), want.attributes},
		{"Sizeof(cmsgSignerInfo)", unsafe.Sizeof(cmsgSignerInfo{}), want.signerInfo},
		{"Offsetof(cmsgSignerInfo.UnauthAttrs)", unsafe.Offsetof(cmsgSignerInfo{}.UnauthAttrs), want.unauthAttrs},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %d on %s, want %d", tt.name, tt.got, runtime.GOARCH, tt.want)
		}
	}
}
