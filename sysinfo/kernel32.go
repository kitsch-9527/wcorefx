//go:build windows

package sysinfo

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

const localeNameMaxLength = 85

// Processor architecture values for SYSTEM_INFO.wProcessorArchitecture.
const (
	ProcessorArchitectureIntel = 0
	ProcessorArchitectureARM   = 5
	ProcessorArchitectureIA64  = 6
	ProcessorArchitectureAMD64 = 9
	ProcessorArchitectureARM64 = 12
)

type SYSTEM_INFO struct {
	wProcessorArchitecture      uint16
	wReserved                   uint16
	dwPageSize                  uint32
	lpMinimumApplicationAddress uintptr
	lpMaximumApplicationAddress uintptr
	dwActiveProcessorMask       uintptr
	dwNumberOfProcessors        uint32
	dwProcessorType             uint32
	dwAllocationGranularity     uint32
	wProcessorLevel             uint16
	wProcessorRevision          uint16
}

type MEMORYSTATUSEX struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func getNativeSystemInfo() SYSTEM_INFO {
	var info SYSTEM_INFO
	winapi.ProcGetNativeSystemInfo.Call(uintptr(unsafe.Pointer(&info)))
	return info
}

func getTickCount64() uint64 {
	ret, err := winapi.ProcGetTickCount64.CallRet()
	if err == nil {
		return uint64(ret)
	}
	// Fallback for XP: GetTickCount64 不存在时使用 GetTickCount（32-bit, wraps ~49.7 days）
	return getTickCount32()
}

// getTickCount32 使用 32-bit GetTickCount API（XP 兼容）。
func getTickCount32() uint64 {
	ret, _ := winapi.ProcGetTickCount.CallRet()
	return uint64(ret)
}

func globalMemoryStatusEx() (MEMORYSTATUSEX, error) {
	var ms MEMORYSTATUSEX
	ms.dwLength = uint32(unsafe.Sizeof(ms))
	err := winapi.ProcGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if err != nil {
		return ms, fmt.Errorf("GlobalMemoryStatusEx failed: %w", err)
	}
	return ms, nil
}

// NativeSystemInfo 返回 Windows SYSTEM_INFO 结构。
func NativeSystemInfo() SYSTEM_INFO {
	return getNativeSystemInfo()
}

// MemoryStatusEx 返回 Windows MEMORYSTATUSEX 结构。
func MemoryStatusEx() (MEMORYSTATUSEX, error) {
	return globalMemoryStatusEx()
}

// GetSystemDefaultLocaleName 返回系统默认区域名称（如 "en-US"、"zh-CN"）。
func GetSystemDefaultLocaleName() (string, error) {
	var buf [localeNameMaxLength]uint16
	_, err := winapi.ProcGetSystemDefaultLocaleName.CallRet(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(localeNameMaxLength),
	)
	if err != nil {
		return "", fmt.Errorf("GetSystemDefaultLocaleName failed: %w", err)
	}
	return windows.UTF16ToString(buf[:]), nil
}

// ── Accessors ────────────────────────────────────────────────────────────────

// ProcessorArchitecture 返回处理器架构类型。
func (si SYSTEM_INFO) ProcessorArchitecture() uint16 { return si.wProcessorArchitecture }

// NumberOfProcessors 返回逻辑处理器数量。
func (si SYSTEM_INFO) NumberOfProcessors() uint32 { return si.dwNumberOfProcessors }

// TotalPhys 返回物理内存总量（字节）。
func (ms MEMORYSTATUSEX) TotalPhys() uint64 { return ms.ullTotalPhys }

// AvailPhys 返回可用物理内存量（字节）。
func (ms MEMORYSTATUSEX) AvailPhys() uint64 { return ms.ullAvailPhys }

// TotalVirtual 返回虚拟内存总量（字节）。
func (ms MEMORYSTATUSEX) TotalVirtual() uint64 { return ms.ullTotalVirtual }

// AvailVirtual 返回可用虚拟内存量（字节）。
func (ms MEMORYSTATUSEX) AvailVirtual() uint64 { return ms.ullAvailVirtual }
