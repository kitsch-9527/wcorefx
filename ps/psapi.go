//go:build windows

package ps

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

var procGetProcessMemoryInfo = winapi.NewProc("psapi.dll", "GetProcessMemoryInfo")

func getProcessMemoryInfo(handle windows.Handle) (nttypes.ProcessMemoryCounters, error) {
	var mem nttypes.ProcessMemoryCounters
	mem.CB = uint32(unsafe.Sizeof(mem))
	err := procGetProcessMemoryInfo.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&mem)),
		uintptr(mem.CB),
	)
	if err != nil {
		return mem, err
	}
	return mem, nil
}
