//go:build windows

package process

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// IOCounters returns I/O counters for the given process.
func IOCounters(pid uint32) (*ProcessIOCounters, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	var counters ProcessIOCounters
	err = winapi.ProcGetProcessIoCounters.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&counters)),
	)
	if err != nil {
		return nil, fmt.Errorf("GetProcessIoCounters failed: %w", err)
	}

	return &counters, nil
}
