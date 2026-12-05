//go:build windows

package kernel

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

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
