//go:build windows

package process

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows"
)

// Cwd returns the current working directory for the given process.
func Cwd(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return "", fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	is32Bit := Is32BitProcess(h)

	var pathAddr uint64
	var pathLen uint16
	if is32Bit {
		params, err := getUserProcessParams32(h)
		if err != nil {
			return "", fmt.Errorf("getUserProcessParams32 failed: %w", err)
		}
		pathAddr = uint64(params.CurrentDirectoryPathAddress)
		pathLen = params.CurrentDirectoryPathNameLength
	} else {
		params, err := getUserProcessParams64(h)
		if err != nil {
			return "", fmt.Errorf("getUserProcessParams64 failed: %w", err)
		}
		pathAddr = params.CurrentDirectoryPathAddress
		pathLen = params.CurrentDirectoryPathNameLength
	}

	if pathAddr == 0 || pathLen == 0 {
		return "", fmt.Errorf("current directory path is empty")
	}

	buf := readProcessMemory(syscall.Handle(h), is32Bit, pathAddr, uint(pathLen))
	if buf == nil {
		return "", fmt.Errorf("readProcessMemory current directory failed")
	}
	return convertUTF16ToString(buf), nil
}
