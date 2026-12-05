//go:build (windows && amd64) || (windows && arm64)

package process

import (
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestQueryPebAddress64(t *testing.T) {
	h := windows.CurrentProcess()
	addr, err := queryPebAddress(syscall.Handle(h), false)
	if err != nil {
		t.Fatalf("queryPebAddress(false) failed: %v", err)
	}
	if addr == 0 {
		t.Fatal("PEB address is 0")
	}
	t.Logf("64-bit PEB address: 0x%X", addr)
}

func TestReadProcessMemory64(t *testing.T) {
	h := syscall.Handle(windows.CurrentProcess())
	addr, err := queryPebAddress(h, false)
	if err != nil {
		t.Fatalf("queryPebAddress failed: %v", err)
	}
	buf := readProcessMemory(h, false, addr, uint(unsafe.Sizeof(processEnvironmentBlock64{})))
	if buf == nil {
		t.Fatal("readProcessMemory returned nil")
	}
	if len(buf) < int(unsafe.Sizeof(processEnvironmentBlock64{})) {
		t.Fatalf("readProcessMemory returned short buffer: %d bytes", len(buf))
	}
	t.Logf("Read %d bytes from PEB", len(buf))
}
