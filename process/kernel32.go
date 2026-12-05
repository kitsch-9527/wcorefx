//go:build windows

package process

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

func getProcessHandleCount(h windows.Handle) (uint32, error) {
	var count uint32
	err := winapi.ProcGetProcessHandleCount.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&count)),
	)
	if err != nil {
		return 0, err
	}
	return count, nil
}
