//go:build windows

package winapi

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ExpandSystemRoot replaces a leading \SystemRoot prefix in path with the
// actual Windows directory. Returns the original path if the lookup fails.
func ExpandSystemRoot(path string) string {
	const sysroot = `\SystemRoot`
	if !strings.HasPrefix(path, sysroot) {
		return path
	}
	winDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return path
	}
	return strings.Replace(path, sysroot, winDir, 1)
}

// ExpandEnvVars expands %VAR% environment-variable references in s.
//
// Calls kernel32!ExpandEnvironmentStringsW to perform the expansion.
// Returns an error if the system API call fails.
func ExpandEnvVars(s string) (string, error) {
	src, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return "", err
	}
	// Pass 1: query required buffer size (dst=nil, nSize=0).
	// ConvWin32: r1==0 → error, r1>0 → required size in chars (incl null).
	n, err := ProcExpandEnvironmentStringsW.CallRet(
		uintptr(unsafe.Pointer(src)),
		0,
		0,
	)
	if err != nil {
		return "", err
	}
	// Pass 2: allocate buffer and expand.
	buf := make([]uint16, n)
	_, err = ProcExpandEnvironmentStringsW.CallRet(
		uintptr(unsafe.Pointer(src)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(n),
	)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}
