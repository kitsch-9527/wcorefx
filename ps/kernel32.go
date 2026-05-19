//go:build windows

package ps

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

var (
	procGetProcessHandleCount   = winapi.NewProc("kernel32.dll", "GetProcessHandleCount")
	procGetProcessIoCounters    = winapi.NewProc("kernel32.dll", "GetProcessIoCounters")
	procGetPriorityClass        = winapi.NewProc("kernel32.dll", "GetPriorityClass")
	procGetFinalPathNameByHandle = winapi.NewProc("kernel32.dll", "GetFinalPathNameByHandleW")
)

func getProcessHandleCount(h windows.Handle) (uint32, error) {
	var count uint32
	err := procGetProcessHandleCount.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&count)),
	)
	if err != nil {
		return 0, err
	}
	return count, nil
}
