//go:build windows

package ps

import (
	"fmt"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// Suspend suspends the process with the given PID.
func Suspend(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	err = winapi.ProcNtSuspendProcess.Call(uintptr(h))
	if err != nil {
		return fmt.Errorf("NtSuspendProcess failed: %w", err)
	}
	return nil
}

// Resume resumes the process with the given PID.
func Resume(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	err = winapi.ProcNtResumeProcess.Call(uintptr(h))
	if err != nil {
		return fmt.Errorf("NtResumeProcess failed: %w", err)
	}
	return nil
}
