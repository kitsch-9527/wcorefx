//go:build windows

package sysinfo

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

const (
	relationProcessorCore = 0
	allProcessorGroups    = 0xffff // ALL_PROCESSOR_GROUPS for GetActiveProcessorCount
)

// CPUInfo holds processor information.
type CPUInfo struct {
	ModelName    string
	VendorID     string
	Family       string
	Cores        int32
	LogicalCount int32
	MaxMHz       float64
	Arch         string
}

// ProcInfo 处理器基本信息。
type ProcInfo struct {
	// LogicalCount 逻辑处理器数量（跨处理器组合计）。
	LogicalCount int
	// PhysicalCount 物理核心数（0 表示获取失败）。
	PhysicalCount int
	// ProcessorArchitecture wProcessorArchitecture 原始值，可配合 ProcessorArchitecture* 常量判断。
	ProcessorArchitecture uint16
	// ArchName 架构名称（如 "x86_64"、"i686"、"arm64"、"ia64"）。
	ArchName string
}

// GetProcInfo 返回统一的处理器基本信息。
func GetProcInfo() *ProcInfo {
	info := getNativeSystemInfo()
	arch, _ := KernelArch()
	return &ProcInfo{
		LogicalCount:          LogicalCPUCount(),
		PhysicalCount:         PhysicalCPUCount(),
		ProcessorArchitecture: info.wProcessorArchitecture,
		ArchName:              arch,
	}
}

// LogicalCPUCount returns the number of logical processors across all processor groups.
// Falls back to GetNativeSystemInfo.dwNumberOfProcessors on pre-Win7 systems where
// GetActiveProcessorCount is not available.
func LogicalCPUCount() int {
	// Use our lazy-loading Proc which returns error (not panic) when the proc
	// doesn't exist — e.g. GetActiveProcessorCount was added in Windows 7.
	ret, err := winapi.ProcGetActiveProcessorCount.CallRet(allProcessorGroups)
	if err == nil && int(ret) > 0 {
		return int(ret)
	}
	// Fallback for XP: use GetNativeSystemInfo (available on all Windows versions)
	return int(getNativeSystemInfo().NumberOfProcessors())
}

// PhysicalCPUCount returns the number of physical cores.
// Uses GetLogicalProcessorInformationEx to enumerate RelationProcessorCore entries.
func PhysicalCPUCount() int {
	var bufSize uint32
	// First call with NULL buffer to get required size.
	// This is expected to fail with ERROR_INSUFFICIENT_BUFFER.
	winapi.ProcGetLogicalProcessorInformationEx.Call(
		uintptr(relationProcessorCore),
		0,
		uintptr(unsafe.Pointer(&bufSize)),
	)
	if bufSize == 0 {
		return LogicalCPUCount()
	}

	buf := make([]byte, bufSize)
	err := winapi.ProcGetLogicalProcessorInformationEx.Call(
		uintptr(relationProcessorCore),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufSize)),
	)
	if err != nil {
		return LogicalCPUCount()
	}
	return countProcessorCoreEntries(buf)
}

func countProcessorCoreEntries(buf []byte) int {
	var count int
	offset := 0
	for offset+8 <= len(buf) {
		rel := *(*uint32)(unsafe.Pointer(&buf[offset]))
		size := *(*uint32)(unsafe.Pointer(&buf[offset+4]))
		if size == 0 {
			break
		}
		if rel == relationProcessorCore {
			count++
		}
		offset += int(size)
	}
	return count
}

// KernelArch returns the processor architecture string (e.g. "x86_64", "arm64").
func KernelArch() (string, error) {
	info := getNativeSystemInfo()
	switch info.wProcessorArchitecture {
	case ProcessorArchitectureIntel:
		return "i686", nil
	case ProcessorArchitectureARM:
		return "arm", nil
	case ProcessorArchitectureIA64:
		return "ia64", nil
	case ProcessorArchitectureAMD64:
		return "x86_64", nil
	case ProcessorArchitectureARM64:
		return "arm64", nil
	default:
		return "", fmt.Errorf("unknown processor architecture: %d", info.wProcessorArchitecture)
	}
}

// GetCPUInfo returns information about the processor.
func GetCPUInfo() (*CPUInfo, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`HARDWARE\DESCRIPTION\System\CentralProcessor\0`,
		registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open CPU registry key failed: %w", err)
	}
	defer k.Close()

	modelName, _, _ := k.GetStringValue("ProcessorNameString")
	vendor, _, _ := k.GetStringValue("VendorIdentifier")

	var maxMhz float64
	if mhz, _, err := k.GetIntegerValue("~MHz"); err == nil {
		maxMhz = float64(mhz)
	}

	arch, _ := KernelArch()

	return &CPUInfo{
		ModelName:    strings.TrimSpace(modelName),
		VendorID:     strings.TrimSpace(vendor),
		Cores:        int32(PhysicalCPUCount()),
		LogicalCount: int32(LogicalCPUCount()),
		MaxMHz:       maxMhz,
		Arch:         arch,
	}, nil
}
