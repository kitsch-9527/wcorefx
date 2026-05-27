//go:build windows

package ps

import (
	"context"
	"fmt"
	"sort"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// Severity represents the severity level of a detected anomaly.
type Severity int

const (
	SevInfo     Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "info"
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// HookInfo describes a detected inline hook on a function entry point.
type HookInfo struct {
	ProcessID     uint32
	ModuleName    string
	FunctionName  string
	FunctionAddr  uintptr
	HookType      string
	HookTarget    uintptr
	OriginalBytes []byte
	CurrentBytes  []byte
	Severity      Severity
}

// ShellcodeInfo describes a detected executable memory region not backed by a loaded module.
type ShellcodeInfo struct {
	ProcessID   uint32
	BaseAddress uintptr
	RegionSize  uintptr
	Protect     uint32
	Type        uint32
	Entropy     float64
	Reason      string
	Severity    Severity
}

// PermissionIssue describes a detected memory permission anomaly.
type PermissionIssue struct {
	ProcessID        uint32
	BaseAddress      uintptr
	RegionSize       uintptr
	ExpectedProtect  uint32
	ActualProtect    uint32
	IssueType        string
	Severity         Severity
}

// ScannerOption configures a ProcessScanner.
type ScannerOption func(*ProcessScanner)

// WithIATCheck enables IAT hook detection in addition to inline hook detection.
// IAT detection is more expensive as it requires per-module PE parsing and
// per-import function pointer comparison.
func WithIATCheck() ScannerOption {
	return func(s *ProcessScanner) { s.checkIAT = true }
}

// moduleRange represents a memory address range occupied by a loaded module.
type moduleRange struct {
	base uintptr
	end  uintptr
	mod  ModuleInfo
}

// moduleRangeSet provides sorted binary-search lookup of module by address.
type moduleRangeSet struct {
	ranges []moduleRange
}

// newModuleRangeSet builds a sorted range set from a module list.
func newModuleRangeSet(modules []ModuleInfo) *moduleRangeSet {
	mrs := &moduleRangeSet{
		ranges: make([]moduleRange, 0, len(modules)),
	}
	for _, m := range modules {
		if m.Size == 0 {
			continue
		}
		mrs.ranges = append(mrs.ranges, moduleRange{
			base: uintptr(m.Base),
			end:  uintptr(m.Base) + uintptr(m.Size),
			mod:  m,
		})
	}
	sort.Slice(mrs.ranges, func(i, j int) bool {
		return mrs.ranges[i].base < mrs.ranges[j].base
	})
	return mrs
}

// Find returns the module containing the given address, if any.
func (mrs *moduleRangeSet) Find(addr uintptr) (ModuleInfo, bool) {
	n := len(mrs.ranges)
	idx := sort.Search(n, func(i int) bool {
		return mrs.ranges[i].end > addr
	})
	if idx < n && addr >= mrs.ranges[idx].base && addr < mrs.ranges[idx].end {
		return mrs.ranges[idx].mod, true
	}
	return ModuleInfo{}, false
}

// Contains returns true if the address falls within any known module range.
func (mrs *moduleRangeSet) Contains(addr uintptr) bool {
	_, ok := mrs.Find(addr)
	return ok
}

// ProcessScanner scans a target process for memory anomalies.
// Create with NewProcessScanner, call one or more Detect* methods, then Close.
type ProcessScanner struct {
	pid       uint32
	h         windows.Handle
	modules   []ModuleInfo
	modRanges *moduleRangeSet
	regions   []MemoryRegion
	checkIAT  bool
}

// scanAllRegions enumerates all committed memory regions without filtering.
func (s *ProcessScanner) scanAllRegions() error {
	var si nttypes.SystemInfo
	winapi.ProcGetNativeSystemInfo.Call(
		uintptr(unsafe.Pointer(&si)),
	)

	addr := si.LpMinimumApplicationAddress
	maxAddr := uintptr(si.LpMaximumApplicationAddress)

	for {
		var mbi nttypes.MemoryBasicInformation
		err := winapi.ProcVirtualQueryEx.Call(
			uintptr(s.h),
			addr,
			uintptr(unsafe.Pointer(&mbi)),
			uintptr(unsafe.Sizeof(mbi)),
		)
		if err != nil {
			break
		}

		if mbi.State == MemCommit {
			s.regions = append(s.regions, MemoryRegion{
				BaseAddress:       mbi.BaseAddress,
				RegionSize:        mbi.RegionSize,
				Protect:           mbi.Protect,
				AllocationProtect: mbi.AllocationProtect,
				State:             mbi.State,
				Type:              mbi.Type,
			})
		}

		nextAddr := mbi.BaseAddress + mbi.RegionSize
		if nextAddr <= addr || nextAddr >= maxAddr {
			break
		}
		addr = nextAddr
	}

	return nil
}

// NewProcessScanner creates a scanner for the given process.
// It captures a snapshot of the process's modules and memory regions.
// The caller must call Close when done.
func NewProcessScanner(ctx context.Context, pid uint32, opts ...ScannerOption) (*ProcessScanner, error) {
	h, err := windows.OpenProcess(
		windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ,
		false, pid,
	)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}

	modules, err := Modules(pid)
	if err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("Modules failed: %w", err)
	}

	s := &ProcessScanner{
		pid:       pid,
		h:         h,
		modules:   modules,
		modRanges: newModuleRangeSet(modules),
	}
	for _, opt := range opts {
		opt(s)
	}

	if err := s.scanAllRegions(); err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("memory scan failed: %w", err)
	}

	return s, nil
}

// Close releases the process handle.
func (s *ProcessScanner) Close() error {
	return windows.CloseHandle(s.h)
}
