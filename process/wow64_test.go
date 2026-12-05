//go:build windows

package process

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
)

func TestIs32BitProcess(t *testing.T) {
	h := windows.CurrentProcess()
	result := Is32BitProcess(h)
	t.Logf("Is32BitProcess(current) = %v", result)
}

func TestSystemInfoSize(t *testing.T) {
	size := unsafe.Sizeof(nttypes.SystemInfo{})
	// On 64-bit: 48 bytes; on 32-bit: 36 bytes
	if size != 48 && size != 36 {
		t.Errorf("unexpected systemInfo size: got %d, expected 48 (64-bit) or 36 (32-bit)", size)
	}
}

func TestSystemInfoProcessorArchitecture(t *testing.T) {
	if processorArchitecture != processorArchitectureAmd64 &&
		processorArchitecture != processorArchitectureIntel &&
		processorArchitecture != processorArchitectureArm &&
		processorArchitecture != processorArchitectureArm64 &&
		processorArchitecture != processorArchitectureIa64 {
		t.Errorf("unexpected processor architecture: %d", processorArchitecture)
	}
	t.Logf("ProcessorArchitecture = %d", processorArchitecture)
}
