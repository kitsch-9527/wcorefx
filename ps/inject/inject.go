//go:build windows

package inject

import (
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"github.com/kitsch-9527/wcorefx/ps"
	"golang.org/x/sys/windows"
)

const (
	waitTimeout uint32 = 0x00000102
	waitObject0 uint32 = 0x00000000
)

// kernel32 function addresses for remote thread execution.
// Lazily resolved via LoadLibrary+GetProcAddress (no x/sys/windows dependency).
var (
	kernel32Once     sync.Once
	loadLibraryWAddr uintptr
	freeLibraryAddr  uintptr
)

func lazyKernel32Addrs() (loadLib, freeLib uintptr) {
	kernel32Once.Do(func() {
		h, err := syscall.LoadLibrary("kernel32.dll")
		if err != nil {
			return // kernel32 is always loaded in every Windows process
		}
		loadLibraryWAddr, _ = syscall.GetProcAddress(h, "LoadLibraryW")
		freeLibraryAddr, _ = syscall.GetProcAddress(h, "FreeLibrary")
		// Keep the DLL loaded for the lifetime of the process.
		// FreeLibrary is not called here since kernel32 refcount is managed
		// by the OS loader.
	})
	return loadLibraryWAddr, freeLibraryAddr
}

// InjectDLL injects a DLL into the target process.
// The caller architecture MUST match the target process architecture.
// Process access needed: PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
// PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ
// Returns the remote HMODULE of the loaded DLL.
func InjectDLL(pid uint32, dllPath string, timeout time.Duration) (moduleHandle uintptr, err error) {
	h, err := windows.OpenProcess(
		windows.PROCESS_CREATE_THREAD|windows.PROCESS_QUERY_INFORMATION|
			windows.PROCESS_VM_OPERATION|windows.PROCESS_VM_WRITE|windows.PROCESS_VM_READ,
		false, pid)
	if err != nil {
		return 0, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	// Architecture guard: caller bitness must match target bitness.
	caller64 := runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"
	targetIs32 := ps.Is32BitProcess(h)
	if targetIs32 == caller64 {
		// Mismatch: both true (64-bit caller, 32-bit target)
		// or both false (32-bit caller, 64-bit target).
		return 0, fmt.Errorf("architecture mismatch: %s-bit caller cannot inject into %s-bit target",
			bitness(caller64), bitness(!targetIs32))
	}

	// Convert DLL path to UTF-16 with null terminator.
	pathUtf16, err := windows.UTF16FromString(dllPath)
	if err != nil {
		return 0, fmt.Errorf("UTF16FromString failed: %w", err)
	}
	pathSize := uintptr(len(pathUtf16) * 2)

	// Allocate memory in the target process for the DLL path.
	remoteAddr, err := winapi.ProcVirtualAllocEx.CallRet(
		uintptr(h),
		0, // lpAddress: let system choose
		pathSize,
		windows.MEM_COMMIT|windows.MEM_RESERVE,
		windows.PAGE_READWRITE,
	)
	if err != nil {
		return 0, fmt.Errorf("VirtualAllocEx failed: %w", err)
	}
	defer winapi.ProcVirtualFreeEx.Call(uintptr(h), remoteAddr, 0, windows.MEM_RELEASE)

	// Write the DLL path into the allocated remote memory.
	err = winapi.ProcWriteProcessMemory.Call(
		uintptr(h),
		remoteAddr,
		uintptr(unsafe.Pointer(&pathUtf16[0])),
		pathSize,
		0, // lpNumberOfBytesWritten: nil
	)
	if err != nil {
		return 0, fmt.Errorf("WriteProcessMemory failed: %w", err)
	}

	// Resolve the address of LoadLibraryW in kernel32.dll.
	loadLibAddr, _ := lazyKernel32Addrs()

	// Create a remote thread that calls LoadLibraryW(remoteAddr).
	threadHandle, err := winapi.ProcCreateRemoteThread.CallRet(
		uintptr(h),
		0, // lpThreadAttributes: default security
		0, // dwStackSize: default
		loadLibAddr,
		remoteAddr,
		0, // dwCreationFlags: run immediately
		0, // lpThreadId: nil
	)
	if err != nil {
		return 0, fmt.Errorf("CreateRemoteThread failed: %w", err)
	}
	defer windows.CloseHandle(windows.Handle(threadHandle))

	// Wait for the remote thread to finish.
	waitEvent, err := windows.WaitForSingleObject(
		windows.Handle(threadHandle),
		uint32(timeout.Milliseconds()),
	)
	if err != nil {
		return 0, fmt.Errorf("WaitForSingleObject failed: %w", err)
	}
	if waitEvent == waitTimeout {
		return 0, fmt.Errorf("remote thread timed out after %v", timeout)
	}
	if waitEvent != waitObject0 {
		return 0, fmt.Errorf("WaitForSingleObject returned unexpected event: %v", waitEvent)
	}

	// Retrieve the thread exit code which is the HMODULE of the loaded DLL.
	var exitCode uint32
	err = winapi.ProcGetExitCodeThread.Call(
		uintptr(threadHandle),
		uintptr(unsafe.Pointer(&exitCode)),
	)
	if err != nil {
		return 0, fmt.Errorf("GetExitCodeThread failed: %w", err)
	}
	if exitCode == 0 {
		return 0, fmt.Errorf("LoadLibraryW in target returned NULL, dllPath=%q", dllPath)
	}

	return uintptr(exitCode), nil
}

// UnloadDLL unloads a DLL from the target process using remote thread + FreeLibrary.
// moduleHandle should be obtained from InjectDLL or the ps.Modules() function.
func UnloadDLL(pid uint32, moduleHandle uintptr, timeout time.Duration) error {
	h, err := windows.OpenProcess(
		windows.PROCESS_CREATE_THREAD|windows.PROCESS_VM_OPERATION,
		false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	// Resolve the address of FreeLibrary in kernel32.dll.
	_, freeLibAddr := lazyKernel32Addrs()

	// Create a remote thread that calls FreeLibrary(moduleHandle).
	threadHandle, err := winapi.ProcCreateRemoteThread.CallRet(
		uintptr(h),
		0, // lpThreadAttributes: default security
		0, // dwStackSize: default
		freeLibAddr,
		moduleHandle,
		0, // dwCreationFlags: run immediately
		0, // lpThreadId: nil
	)
	if err != nil {
		return fmt.Errorf("CreateRemoteThread failed: %w", err)
	}
	defer windows.CloseHandle(windows.Handle(threadHandle))

	// Wait for the remote thread to finish.
	waitEvent, err := windows.WaitForSingleObject(
		windows.Handle(threadHandle),
		uint32(timeout.Milliseconds()),
	)
	if err != nil {
		return fmt.Errorf("WaitForSingleObject failed: %w", err)
	}
	if waitEvent == waitTimeout {
		return fmt.Errorf("remote thread timed out after %v", timeout)
	}
	if waitEvent != waitObject0 {
		return fmt.Errorf("WaitForSingleObject returned unexpected event: %v", waitEvent)
	}

	return nil
}

// bitness returns "32" or "64" for the given flag.
func bitness(is64 bool) string {
	if is64 {
		return "64"
	}
	return "32"
}
