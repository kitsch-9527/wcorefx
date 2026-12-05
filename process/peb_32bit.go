//go:build (windows && 386) || (windows && arm)

package process

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// A 32-bit process reads a 32-bit process with the calls of its own
// bitness. It reads a 64-bit process through the NtWow64 functions, which
// exist in the ntdll of 64-bit Windows and not on 32-bit Windows.

var (
	ntWow64Once                      sync.Once
	ntWow64QueryInformationProcess64 *windows.LazyProc
	ntWow64ReadVirtualMemory64       *windows.LazyProc

	errNoNtWow64 = errors.New("reading a 64-bit process needs 64-bit Windows")
)

// ntWow64Query returns the function that tells about a 64-bit process.
func ntWow64Query() (*windows.LazyProc, error) {
	ntWow64Once.Do(func() {
		ntdll := windows.NewLazySystemDLL("ntdll.dll")
		ntWow64QueryInformationProcess64 = ntdll.NewProc("NtWow64QueryInformationProcess64")
		ntWow64ReadVirtualMemory64 = ntdll.NewProc("NtWow64ReadVirtualMemory64")
	})
	if err := ntWow64QueryInformationProcess64.Find(); err != nil {
		return nil, fmt.Errorf("%w: %v", errNoNtWow64, err)
	}
	return ntWow64QueryInformationProcess64, nil
}

// ntWow64Read returns the function that reads the memory of a 64-bit
// process.
func ntWow64Read() (*windows.LazyProc, error) {
	if _, err := ntWow64Query(); err != nil {
		return nil, err
	}
	if err := ntWow64ReadVirtualMemory64.Find(); err != nil {
		return nil, fmt.Errorf("%w: %v", errNoNtWow64, err)
	}
	return ntWow64ReadVirtualMemory64, nil
}

// ntStatus turns the status that an NT function returned into an error. A
// negative status reports a failure.
func ntStatus(status uintptr) error {
	if int32(status) < 0 {
		return windows.NTStatus(int32(status))
	}
	return nil
}

// processBasicInformation32 mirrors the PROCESS_BASIC_INFORMATION structure
// as a 32-bit process has it.
type processBasicInformation32 struct {
	Reserved1       uint32
	PebBaseAddress  uint32
	Reserved2       uint32
	Reserved3       uint32
	UniqueProcessID uint32
	Reserved4       uint32
}

// pebAddress32 returns the address of the process environment block of the
// 32-bit process that handle opens.
func pebAddress32(handle windows.Handle) (uint64, error) {
	var info processBasicInformation32
	if err := windows.NtQueryInformationProcess(
		handle,
		windows.ProcessBasicInformation,
		unsafe.Pointer(&info),
		uint32(unsafe.Sizeof(info)),
		nil,
	); err != nil {
		return 0, err
	}
	if info.PebBaseAddress == 0 {
		return 0, errors.New("the process has no process environment block")
	}
	return uint64(info.PebBaseAddress), nil
}

// pebAddress64 returns the address of the process environment block of the
// 64-bit process that handle opens.
func pebAddress64(handle windows.Handle) (uint64, error) {
	query, err := ntWow64Query()
	if err != nil {
		return 0, err
	}
	var info processBasicInformation64
	var returned uint32
	status, _, _ := query.Call(
		uintptr(handle),
		uintptr(windows.ProcessBasicInformation),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if err := ntStatus(status); err != nil {
		return 0, err
	}
	if info.PebBaseAddress == 0 {
		return 0, errors.New("the process has no process environment block")
	}
	return info.PebBaseAddress, nil
}

// memoryBasicInformation mirrors the Win32 MEMORY_BASIC_INFORMATION32
// structure, which has no PartitionId field.
type memoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

// maxAddress is the first address that a 32-bit process cannot query.
const maxAddress uintptr = 0x7fffffff

// readInto32 copies the memory at address in the 32-bit process that handle
// opens into buffer and returns the number of bytes that it copied.
func readInto32(handle windows.Handle, address uint32, buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	var read uintptr
	_, err := winapi.ProcNtReadVirtualMemory.CallRet(
		uintptr(handle),
		uintptr(address),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&read)),
	)
	return int(read), err
}

// readInto64 copies the memory at address in the 64-bit process that handle
// opens into buffer and returns the number of bytes that it copied.
func readInto64(handle windows.Handle, address uint64, buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	read, err := ntWow64Read()
	if err != nil {
		return 0, err
	}
	var readSize uint64
	// The 64-bit arguments of the function are pairs of 32-bit words.
	status, _, _ := read.Call(
		uintptr(handle),
		uintptr(address&0xffffffff), uintptr(address>>32),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)), 0,
		uintptr(unsafe.Pointer(&readSize)),
	)
	if err := ntStatus(status); err != nil {
		return int(readSize), err
	}
	return int(readSize), nil
}
