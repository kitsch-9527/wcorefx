//go:build (windows && amd64) || (windows && arm64)

package process

import (
	"syscall"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

func queryPebAddress(procHandle syscall.Handle, is32BitTarget bool) (uint64, error) {
	if is32BitTarget {
		var wow64 uint32
		var retLen uint32
		_, err := winapi.ProcNtQueryInformationProcess.CallRet(
			uintptr(procHandle),
			processWow64Information,
			uintptr(unsafe.Pointer(&wow64)),
			uintptr(unsafe.Sizeof(wow64)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if err != nil {
			return 0, err
		}
		return uint64(wow64), nil
	}
	var pbi processBasicInformation64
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
	return pbi.PebBaseAddress, nil
}

func readProcessMemory(h syscall.Handle, _ bool, address uint64, size uint) []byte {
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
