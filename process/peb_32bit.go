//go:build (windows && 386) || (windows && arm)

package process

import (
	"sync"
	"syscall"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

var (
	procNtWow64QueryInformationProcess64 uintptr
	procNtWow64ReadVirtualMemory64       uintptr
	ntWow64Once                          sync.Once
)

func loadNtWow64Procs() {
	ntWow64Once.Do(func() {
		dll, err := syscall.LoadDLL("ntdll.dll")
		if err != nil {
			return
		}
		defer dll.Release()
		if p, err := dll.FindProc("NtWow64QueryInformationProcess64"); err == nil {
			procNtWow64QueryInformationProcess64 = p.Addr()
		}
		if p, err := dll.FindProc("NtWow64ReadVirtualMemory64"); err == nil {
			procNtWow64ReadVirtualMemory64 = p.Addr()
		}
	})
}

func callNtWow64QueryInfo(procHandle syscall.Handle, buf unsafe.Pointer, bufSize uint32) error {
	loadNtWow64Procs()
	if procNtWow64QueryInformationProcess64 == 0 {
		return syscall.Errno(127) // ERROR_PROC_NOT_FOUND
	}
	var retLen uint32
	r1, _, e1 := syscall.SyscallN(procNtWow64QueryInformationProcess64,
		uintptr(procHandle),
		0, // ProcessBasicInformation
		uintptr(buf),
		uintptr(bufSize),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if int32(r1) < 0 {
		return e1
	}
	return nil
}

func callNtWow64ReadVM(h syscall.Handle, address uint64, buf []byte) (uintptr, error) {
	loadNtWow64Procs()
	if procNtWow64ReadVirtualMemory64 == 0 {
		return 0, syscall.Errno(127) // ERROR_PROC_NOT_FOUND
	}
	var bytesRead uint64
	r1, _, e1 := syscall.SyscallN(procNtWow64ReadVirtualMemory64,
		uintptr(h),
		uintptr(address&0xFFFFFFFF),
		uintptr(address>>32),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0, // NumberOfBytesToRead high 32 bits (ULONG64 on 32-bit)
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if int32(r1) < 0 {
		return 0, e1
	}
	// bytesRead is ULONG64 but on 386 the read value fits in uintptr
	return uintptr(bytesRead), nil
}

func queryPebAddress(procHandle syscall.Handle, is32BitTarget bool) (uint64, error) {
	if is32BitTarget {
		var pbi processBasicInformation32
		var retLen uint32
		_, err := winapi.ProcNtQueryInformationProcess.CallRet(
			uintptr(procHandle),
			processBasicInformation,
			uintptr(unsafe.Pointer(&pbi)),
			uintptr(unsafe.Sizeof(pbi)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if err != nil {
			return 0, err
		}
		return uint64(pbi.PebBaseAddress), nil
	}
	var pbi64 processBasicInformation64
	err := callNtWow64QueryInfo(procHandle, unsafe.Pointer(&pbi64), uint32(unsafe.Sizeof(pbi64)))
	if err != nil {
		return 0, err
	}
	return pbi64.PebBaseAddress, nil
}

func readProcessMemory(h syscall.Handle, is32BitTarget bool, address uint64, size uint) []byte {
	if is32BitTarget {
		buf := make([]byte, size)
		var bytesRead uintptr
		_, err := winapi.ProcNtReadVirtualMemory.CallRet(
			uintptr(h),
			uintptr(address),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(size),
			uintptr(unsafe.Pointer(&bytesRead)),
		)
		if err != nil {
			return nil
		}
		return buf[:bytesRead]
	}
	buf := make([]byte, size)
	bytesRead, err := callNtWow64ReadVM(h, address, buf)
	if err != nil {
		return nil
	}
	return buf[:bytesRead]
}
