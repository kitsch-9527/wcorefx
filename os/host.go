//go:build windows

package os

import (
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// osVersionInfoExW matches the Windows OSVERSIONINFOEXW structure.
type osVersionInfoExW struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]uint16
	wServicePackMajor   uint16
	wServicePackMinor   uint16
	wSuiteMask          uint16
	wProductType        uint8
	wReserved           uint8
}

var procRtlGetVersion = winapi.NewProc("ntdll.dll", "RtlGetVersion", winapi.ConvNTSTATUS)

// HostInfo holds system host information.
type HostInfo struct {
	Platform       string
	PlatformFamily string
	PlatformVer    string
	DisplayVersion string
	KernelArch     string
	HostID         string
	Uptime         uint64
	BootTime       uint64
}

// GetHostInfo returns system host information.
func GetHostInfo() (*HostInfo, error) {
	arch, _ := KernelArch()
	uptime := getTickCount64() / 1000
	bootTime := uint64(time.Now().Unix()) - uptime

	platform := regReadString(
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
		"ProductName",
	)
	displayVer := regReadString(
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
		"DisplayVersion",
	)

	// Windows 11 detection: build >= 22000, replace "Windows 10" with "Windows 11"
	build := BuildNumber()
	if build >= 22000 {
		platform = strings.ReplaceAll(platform, "Windows 10", "Windows 11")
	}

	family := getPlatformFamily()
	ver := getPlatformVersion()

	hostID := regReadString(
		`SOFTWARE\Microsoft\Cryptography`,
		"MachineGuid",
	)

	return &HostInfo{
		Platform:       platform,
		PlatformFamily: family,
		PlatformVer:    ver,
		DisplayVersion: displayVer,
		KernelArch:     arch,
		HostID:         hostID,
		Uptime:         uptime,
		BootTime:       bootTime,
	}, nil
}

func getPlatformFamily() string {
	var info osVersionInfoExW
	info.dwOSVersionInfoSize = uint32(unsafe.Sizeof(info))
	err := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
	if err != nil {
		return ""
	}
	switch info.wProductType {
	case 1:
		return "Standalone Workstation"
	case 2:
		return "Server (Domain Controller)"
	case 3:
		return "Server"
	default:
		return fmt.Sprintf("Unknown (%d)", info.wProductType)
	}
}

func getPlatformVersion() string {
	var info osVersionInfoExW
	info.dwOSVersionInfoSize = uint32(unsafe.Sizeof(info))
	err := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber)
}

// regReadString reads a REG_SZ value from HKLM using raw registry API.
func regReadString(subKey, valueName string) string {
	subKeyPtr, err := windows.UTF16PtrFromString(subKey)
	if err != nil {
		return ""
	}

	var hKey windows.Handle
	err = windows.RegOpenKeyEx(
		windows.HKEY_LOCAL_MACHINE,
		subKeyPtr,
		0,
		windows.KEY_READ|0x0100, // KEY_WOW64_64KEY
		&hKey,
	)
	if err != nil {
		return ""
	}
	defer windows.RegCloseKey(hKey)

	var bufSize uint32 = 1024
	buf := make([]uint16, bufSize)
	var valueType uint32
	err = windows.RegQueryValueEx(
		hKey,
		windows.StringToUTF16Ptr(valueName),
		nil,
		&valueType,
		(*byte)(unsafe.Pointer(&buf[0])),
		&bufSize,
	)
	if err != nil {
		return ""
	}
	if valueType != windows.REG_SZ && valueType != windows.REG_EXPAND_SZ {
		return ""
	}
	return windows.UTF16ToString(buf[:bufSize/2])
}
