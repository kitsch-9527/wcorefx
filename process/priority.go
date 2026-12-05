//go:build windows

package process

import (
	"fmt"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// Priority returns the priority class for the given process as an integer value.
func Priority(pid uint32) (int32, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	r1, err := winapi.ProcGetPriorityClass.CallRet(uintptr(h))
	if err != nil {
		return 0, fmt.Errorf("GetPriorityClass failed: %w", err)
	}

	pri, ok := priorityClassMap[r1]
	if !ok {
		return 0, fmt.Errorf("unknown priority class: 0x%X", r1)
	}
	return pri, nil
}
