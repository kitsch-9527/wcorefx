//go:build windows

package obj

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

func enumDeviceDrivers(drivers *uintptr, cb uint32, lpcNeeded *uint32) error {
	return winapi.ProcEnumDeviceDrivers.Call(
		uintptr(unsafe.Pointer(drivers)),
		uintptr(cb),
		uintptr(unsafe.Pointer(lpcNeeded)),
	)
}

func getDeviceDriverFileName(driver uintptr, lpFilename *uint16, nSize uint32) error {
	return winapi.ProcGetDeviceDriverFileNameW.Call(
		driver,
		uintptr(unsafe.Pointer(lpFilename)),
		uintptr(nSize),
	)
}

func getDeviceDriverBaseName(driver uintptr, lpBaseName *uint16, nSize uint32) error {
	return winapi.ProcGetDeviceDriverBaseNameW.Call(
		driver,
		uintptr(unsafe.Pointer(lpBaseName)),
		uintptr(nSize),
	)
}

func getProcessMemoryInfo(h windows.Handle, mem *nttypes.ProcessMemoryCounters) error {
	return winapi.ProcGetProcessMemoryInfo.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(mem)),
		uintptr(unsafe.Sizeof(*mem)),
	)
}
