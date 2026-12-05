//go:build windows

package process

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// convertUTF16ToString converts raw UTF-16 LE bytes to a Go string.
func convertUTF16ToString(src []byte) string {
	if len(src) < 2 {
		return ""
	}
	// Ensure even length for UTF-16
	src = src[:len(src)&^1]
	u16 := make([]uint16, len(src)/2)
	for i := range u16 {
		u16[i] = uint16(src[2*i]) | uint16(src[2*i+1])<<8
	}
	return windows.UTF16ToString(u16)
}

// getUserProcessParams32 reads the 32-bit RTL_USER_PROCESS_PARAMETERS from the
// target process and returns a copy. The target must be a 32-bit process.
func getUserProcessParams32(h windows.Handle) (*rtlUserProcessParameters32, error) {
	pebAddr, err := queryPebAddress(syscall.Handle(h), true)
	if err != nil {
		return nil, fmt.Errorf("queryPebAddress failed: %w", err)
	}
	if pebAddr == 0 {
		return nil, fmt.Errorf("PEB address is 0")
	}
	pebData := readProcessMemory(syscall.Handle(h), true, pebAddr, uint(unsafe.Sizeof(processEnvironmentBlock32{})))
	if len(pebData) < int(unsafe.Sizeof(processEnvironmentBlock32{})) {
		return nil, fmt.Errorf("readProcessMemory PEB failed")
	}
	peb := (*processEnvironmentBlock32)(unsafe.Pointer(&pebData[0]))
	if peb.ProcessParameters == 0 {
		return nil, fmt.Errorf("ProcessParameters is 0")
	}
	paramsData := readProcessMemory(syscall.Handle(h), true, uint64(peb.ProcessParameters), uint(unsafe.Sizeof(rtlUserProcessParameters32{})))
	if len(paramsData) < int(unsafe.Sizeof(rtlUserProcessParameters32{})) {
		return nil, fmt.Errorf("readProcessMemory ProcessParameters failed")
	}
	return (*rtlUserProcessParameters32)(unsafe.Pointer(&paramsData[0])), nil
}

// getUserProcessParams64 reads the 64-bit RTL_USER_PROCESS_PARAMETERS from the
// target process and returns a copy. The target must be a 64-bit process.
func getUserProcessParams64(h windows.Handle) (*rtlUserProcessParameters64, error) {
	pebAddr, err := queryPebAddress(syscall.Handle(h), false)
	if err != nil {
		return nil, fmt.Errorf("queryPebAddress failed: %w", err)
	}
	if pebAddr == 0 {
		return nil, fmt.Errorf("PEB address is 0")
	}
	pebData := readProcessMemory(syscall.Handle(h), false, pebAddr, uint(unsafe.Sizeof(processEnvironmentBlock64{})))
	if len(pebData) < int(unsafe.Sizeof(processEnvironmentBlock64{})) {
		return nil, fmt.Errorf("readProcessMemory PEB failed")
	}
	peb := (*processEnvironmentBlock64)(unsafe.Pointer(&pebData[0]))
	if peb.ProcessParameters == 0 {
		return nil, fmt.Errorf("ProcessParameters is 0")
	}
	paramsData := readProcessMemory(syscall.Handle(h), false, peb.ProcessParameters, uint(unsafe.Sizeof(rtlUserProcessParameters64{})))
	if len(paramsData) < int(unsafe.Sizeof(rtlUserProcessParameters64{})) {
		return nil, fmt.Errorf("readProcessMemory ProcessParameters failed")
	}
	return (*rtlUserProcessParameters64)(unsafe.Pointer(&paramsData[0])), nil
}
