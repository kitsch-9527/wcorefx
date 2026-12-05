//go:build windows

package process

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

// Terminate terminates the process with the given PID and exit code.
func Terminate(pid uint32, exitCode uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	err = winapi.ProcTerminateProcess.Call(uintptr(h), uintptr(exitCode))
	if err != nil {
		return fmt.Errorf("TerminateProcess failed: %w", err)
	}
	return nil
}

// Kill terminates the process with exit code 1.
func Kill(pid uint32) error {
	return Terminate(pid, 1)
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
