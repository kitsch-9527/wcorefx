//go:build windows && 386

package directsys

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func isWow64() bool {
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	proc := k32.NewProc("IsWow64Process")
	if proc.Addr() == 0 {
		return false
	}
	var wow64 uint32
	proc.Call(uintptr(^uintptr(0)), uintptr(unsafe.Pointer(&wow64)))
	return wow64 != 0
}

// TestGetTEB64 verifies getTEB64 reads the 64-bit TEB address (R12).
// This uses the CET-safe jmp far [rsp] return and does NOT call any
// 64-bit functions — it only reads the R12 register.
func TestGetTEB64(t *testing.T) {
	if !isWow64() {
		t.Skip("not running under WoW64")
	}

	teb := getTEB64()
	if teb == 0 {
		t.Fatal("getTEB64() returned 0")
	}
	t.Logf("TEB64 = 0x%X", teb)

	// Verify we can read from the TEB address
	var buf [8]byte
	var nread uintptr
	status := NtReadVirtualMemory(
		^uintptr(0),
		uintptr(teb),
		unsafe.Pointer(&buf[0]),
		uintptr(len(buf)),
		unsafe.Pointer(&nread),
	)
	if int32(status) < 0 {
		t.Fatalf("cannot read TEB64 at 0x%X", teb)
	}
	t.Logf("Read %d bytes from TEB64: % X", nread, buf[:nread])
}

func TestGetNTDLL64(t *testing.T) {
	if !isWow64() {
		t.Skip("not running under WoW64")
	}

	ntdllBase, _ := getNTDLL64()
	if ntdllBase == 0 {
		t.Fatal("getNTDLL64() returned 0")
	}
	t.Logf("64-bit ntdll base = 0x%X", ntdllBase)
}

func TestGetProcAddress64(t *testing.T) {
	if !isWow64() {
		t.Skip("not running under WoW64")
	}

	ntdllBase, _ := getNTDLL64()
	if ntdllBase == 0 {
		t.Fatal("getNTDLL64() failed")
	}

	funcAddr := getProcAddress64(ntdllBase, "NtQueryVirtualMemory")
	if funcAddr == 0 {
		t.Fatal("getProcAddress64(NtQueryVirtualMemory) returned 0")
	}
	t.Logf("64-bit ntdll!NtQueryVirtualMemory = 0x%X", funcAddr)

	funcAddr2 := getProcAddress64(ntdllBase, "NtReadVirtualMemory")
	if funcAddr2 == 0 {
		t.Fatal("getProcAddress64(NtReadVirtualMemory) returned 0")
	}
	t.Logf("64-bit ntdll!NtReadVirtualMemory = 0x%X", funcAddr2)

	if funcAddr == funcAddr2 {
		t.Fatal("both resolved to same address")
	}
}

// TestX64Call6_DebugFunctionBytes reads the target function to verify it's valid.
// X64Call6 cannot call real ntdll functions due to GS/TEB setup issues in
// Heaven's Gate context. This test only verifies the function is resolvable.
func TestX64Call6_DebugFunctionBytes(t *testing.T) {
	if !isWow64() {
		t.Skip("not running under WoW64")
	}

	ntdllBase, _ := getNTDLL64()
	if ntdllBase == 0 {
		t.Skip("getNTDLL64 failed")
	}

	funcAddr := getProcAddress64(ntdllBase, "RtlNtStatusToDosError")
	if funcAddr == 0 {
		t.Skip("RtlNtStatusToDosError not found")
	}
	t.Logf("RtlNtStatusToDosError = 0x%X", funcAddr)

	data, err := readBuf64(funcAddr, 20)
	if err != nil {
		t.Fatalf("read function bytes: %v", err)
	}
	t.Logf("First 20 bytes: % X", data)
}

// TestNtReadVirtualMemory64 tests the WoW64-based 64-bit memory read.
// Uses NtWow64ReadVirtualMemory64 (properly handles GS/TEB context).
// Note: WoW64 APIs require a real process handle (not pseudo-handle).
func TestNtReadVirtualMemory64(t *testing.T) {
	if !isWow64() {
		t.Skip("not running under WoW64")
	}

	// Ensure the cached real handle is available
	ensureWow64Procs()
	if _wow64Handle == 0 {
		t.Fatal("WoW64 handle not available")
	}

	var testVal uint64 = 0xDEADBEEFCAFEBABE
	var buf [8]byte
	var bytesRead uintptr

	status := NtReadVirtualMemory64(
		_wow64Handle,
		uint64(uintptr(unsafe.Pointer(&testVal))),
		unsafe.Pointer(&buf[0]),
		uintptr(len(buf)),
		&bytesRead,
	)
	if int32(status) < 0 {
		t.Fatalf("NtReadVirtualMemory64 failed: NTSTATUS=0x%X", uint32(status))
	}
	got := *(*uint64)(unsafe.Pointer(&buf[0]))
	if got != testVal {
		t.Fatalf("NtReadVirtualMemory64: got 0x%X, want 0x%X", got, testVal)
	}
	t.Logf("NtReadVirtualMemory64: read %d bytes, value=0x%X", bytesRead, got)
}

// TestNtQueryVirtualMemory64 tests querying virtual memory via the 32-bit
// fallback (which dispatches through WoW64 to the 64-bit kernel).
// Only addresses < 4 GB are supported from 386 builds.
func TestNtQueryVirtualMemory64(t *testing.T) {
	if !isWow64() {
		t.Skip("not running under WoW64")
	}

	// Query using the 32-bit NtQueryVirtualMemory (via WoW64 dispatch).
	// On 386 builds, the 32-bit API dispatches through the WoW64 layer,
	// correctly handling 64-bit target processes for addresses < 4 GB.
	var mbi [32]byte
	status := NtQueryVirtualMemory64(
		^uintptr(0), // CurrentProcess pseudo-handle
		0x10000,     // 64-bit address (below 4 GB)
		unsafe.Pointer(&mbi[0]),
		uintptr(len(mbi)),
	)
	if int32(status) < 0 {
		t.Fatalf("NtQueryVirtualMemory64 failed: NTSTATUS=0x%X", uint32(status))
	}
	state := uint32(mbi[20]) | uint32(mbi[21])<<8 | uint32(mbi[22])<<16 | uint32(mbi[23])<<24
	t.Logf("NtQueryVirtualMemory64: state=0x%X", state)
	if state == 0 {
		t.Fatal("MBI.State is 0")
	}
}
