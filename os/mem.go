//go:build windows

package os

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

type performanceInformation struct {
	cb                uint32
	commitTotal       uint64
	commitLimit       uint64
	commitPeak        uint64
	physicalTotal     uint64
	physicalAvailable uint64
	systemCache       uint64
	kernelTotal       uint64
	kernelPaged       uint64
	kernelNonpaged    uint64
	pageSize          uint64
	handleCount       uint32
	processCount      uint32
	threadCount       uint32
}

var (
	procGetPerformanceInfo = winapi.NewProc("psapi.dll", "GetPerformanceInfo")

	procPdhOpenQuery                  = winapi.NewProc("pdh.dll", "PdhOpenQueryW", winapi.ConvErrnoReturn)
	procPdhAddEnglishCounter          = winapi.NewProc("pdh.dll", "PdhAddEnglishCounterW", winapi.ConvErrnoReturn)
	procPdhCollectQueryData           = winapi.NewProc("pdh.dll", "PdhCollectQueryData", winapi.ConvErrnoReturn)
	procPdhGetFormattedCounterValue   = winapi.NewProc("pdh.dll", "PdhGetFormattedCounterValue", winapi.ConvErrnoReturn)
	procPdhCloseQuery                 = winapi.NewProc("pdh.dll", "PdhCloseQuery", winapi.ConvErrnoReturn)
)

// SwapMemory holds paging file (swap) information.
type SwapMemory struct {
	Total       uint64
	Used        uint64
	Free        uint64
	UsedPercent float64
}

// ExtendedMemory holds extended memory information including commit and virtual memory.
type ExtendedMemory struct {
	CommitLimit   uint64
	CommitTotal   uint64
	VirtualTotal  uint64
	VirtualAvail  uint64
	PageFileTotal uint64
	PageFileAvail uint64
}

// GetSwapMemory returns paging file (swap) usage.
func GetSwapMemory() (*SwapMemory, error) {
	pi, err := getPerformanceInfo()
	if err != nil {
		return nil, fmt.Errorf("SwapMemory: %w", err)
	}

	physTotal := pi.physicalTotal * pi.pageSize
	commitLimit := pi.commitLimit * pi.pageSize
	commitTotal := pi.commitTotal * pi.pageSize

	swapTotal := commitLimit - physTotal
	var swapUsed uint64
	if commitTotal > physTotal {
		swapUsed = commitTotal - physTotal
	}
	swapFree := swapTotal - swapUsed

	usedPercent := float64(0)
	if swapTotal > 0 {
		usedPercent = float64(swapUsed) / float64(swapTotal) * 100.0
	}

	// Try to get more accurate usage via PDH counter
	pdhPct := pdhPagingFileUsage()
	if pdhPct >= 0 {
		usedPercent = pdhPct
	}

	return &SwapMemory{
		Total:       swapTotal,
		Used:        swapUsed,
		Free:        swapFree,
		UsedPercent: usedPercent,
	}, nil
}

// GetExtendedMemory returns extended memory information.
func GetExtendedMemory() (*ExtendedMemory, error) {
	ms, err := globalMemoryStatusEx()
	if err != nil {
		return nil, fmt.Errorf("ExtendedMemory: %w", err)
	}

	pi, err := getPerformanceInfo()
	if err != nil {
		return nil, fmt.Errorf("ExtendedMemory: %w", err)
	}

	commitLimit := pi.commitLimit * pi.pageSize
	commitTotal := pi.commitTotal * pi.pageSize

	return &ExtendedMemory{
		CommitLimit:   commitLimit,
		CommitTotal:   commitTotal,
		VirtualTotal:  ms.ullTotalVirtual,
		VirtualAvail:  ms.ullAvailVirtual,
		PageFileTotal: ms.ullTotalPageFile,
		PageFileAvail: ms.ullAvailPageFile,
	}, nil
}

func getPerformanceInfo() (*performanceInformation, error) {
	var pi performanceInformation
	pi.cb = uint32(unsafe.Sizeof(pi))
	err := procGetPerformanceInfo.Call(
		uintptr(unsafe.Pointer(&pi)),
		uintptr(pi.cb),
	)
	if err != nil {
		return nil, fmt.Errorf("GetPerformanceInfo failed: %w", err)
	}
	return &pi, nil
}

// pdhPagingFileUsage queries the PDH counter for paging file usage percentage.
// Returns -1 if PDH query fails (e.g., counter not available on this system).
func pdhPagingFileUsage() float64 {
	var hQuery uintptr
	err := procPdhOpenQuery.Call(0, 0, uintptr(unsafe.Pointer(&hQuery)))
	if err != nil {
		return -1
	}
	defer procPdhCloseQuery.Call(hQuery)

	counterPath := windows.StringToUTF16Ptr(`\Paging File(_Total)\% Usage`)
	var hCounter uintptr
	err = procPdhAddEnglishCounter.Call(
		hQuery,
		uintptr(unsafe.Pointer(counterPath)),
		0,
		uintptr(unsafe.Pointer(&hCounter)),
	)
	if err != nil {
		return -1
	}

	err = procPdhCollectQueryData.Call(hQuery)
	if err != nil {
		return -1
	}

	type pdhFmtCounterValue struct {
		cStatus     uint32
		padding     uint32
		doubleValue float64
	}

	var value pdhFmtCounterValue
	var dwType uint32
	err = procPdhGetFormattedCounterValue.Call(
		hCounter,
		uintptr(0x00000200), // PDH_FMT_DOUBLE
		uintptr(unsafe.Pointer(&dwType)),
		uintptr(unsafe.Pointer(&value)),
	)
	if err != nil {
		return -1
	}

	return value.doubleValue
}
