//go:build windows

package os

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

var procGetSystemTimes = winapi.NewProc("kernel32.dll", "GetSystemTimes")

// CPUTimes holds aggregated CPU time counters since system boot.
type CPUTimes struct {
	User   float64 // seconds
	System float64 // seconds
	Idle   float64 // seconds
}

// TotalCPUTimes returns system-wide CPU time counters.
// KernelTime includes IdleTime, so System = KernelTime - IdleTime.
func TotalCPUTimes() (*CPUTimes, error) {
	var idle, kernel, user windows.Filetime
	err := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if err != nil {
		return nil, fmt.Errorf("GetSystemTimes failed: %w", err)
	}

	idleSec := float64(idle.Nanoseconds()) / 1e9
	kernelSec := float64(kernel.Nanoseconds()) / 1e9
	userSec := float64(user.Nanoseconds()) / 1e9
	systemSec := kernelSec - idleSec

	return &CPUTimes{
		User:   userSec,
		System: systemSec,
		Idle:   idleSec,
	}, nil
}
