//go:build windows

package process

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// CPUTimes returns CPU timing information for the given process.
func CPUTimes(pid uint32) (*ProcessCPUTimes, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	var ct, et, kt, ut windows.Filetime
	err = windows.GetProcessTimes(h, &ct, &et, &kt, &ut)
	if err != nil {
		return nil, fmt.Errorf("GetProcessTimes failed: %w", err)
	}

	return &ProcessCPUTimes{
		CreateTime: ct,
		ExitTime:   et,
		KernelTime: kt,
		UserTime:   ut,
	}, nil
}
