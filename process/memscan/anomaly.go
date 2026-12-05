//go:build windows

package memscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/directsys"
	"github.com/kitsch-9527/wcorefx/pefile"
	"github.com/kitsch-9527/wcorefx/process"
	"golang.org/x/sys/windows"
)

// Memory region type constants (from winnt.h).
const (
	MEM_IMAGE   = 0x1000000
	MEM_MAPPED  = 0x40000
	MEM_PRIVATE = 0x20000
)

// Severity represents the severity level of a detected anomaly.
type Severity int

const (
	SevInfo Severity = iota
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
	ProcessID       uint32
	BaseAddress     uintptr
	RegionSize      uintptr
	ExpectedProtect uint32
	ActualProtect   uint32
	IssueType       string
	Severity        Severity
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
	mod  process.ModuleInfo
}

// moduleRangeSet provides sorted binary-search lookup of module by address.
type moduleRangeSet struct {
	ranges []moduleRange
}

// newModuleRangeSet builds a sorted range set from a module list.
func newModuleRangeSet(modules []process.ModuleInfo) *moduleRangeSet {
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
func (mrs *moduleRangeSet) Find(addr uintptr) (process.ModuleInfo, bool) {
	n := len(mrs.ranges)
	idx := sort.Search(n, func(i int) bool {
		return mrs.ranges[i].end > addr
	})
	if idx < n && addr >= mrs.ranges[idx].base && addr < mrs.ranges[idx].end {
		return mrs.ranges[idx].mod, true
	}
	return process.ModuleInfo{}, false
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
	modules   []process.ModuleInfo
	modRanges *moduleRangeSet
	regions   []MemoryRegion
	checkIAT  bool
}

// scanAllRegions enumerates all committed memory regions using direct syscalls.
func (s *ProcessScanner) scanAllRegions() error {
	addr := uintptr(0x10000) // user space minimum
	maxAddr := defaultMaxAddr

	for {
		var mbi _MEMORY_BASIC_INFORMATION

		status := directsys.NtQueryVirtualMemory(
			uintptr(s.h),
			addr,
			unsafe.Pointer(&mbi),
			unsafe.Sizeof(mbi),
		)
		if status < 0 {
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

	modules, err := process.Modules(pid)
	if err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("list modules: %w", err)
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

// Regions returns a snapshot of all committed memory regions captured at scan time.
func (s *ProcessScanner) Regions() []MemoryRegion {
	out := make([]MemoryRegion, len(s.regions))
	copy(out, s.regions)
	return out
}

// AuditPermissions checks all memory regions for permission anomalies:
//   - W^X violations (write + execute simultaneously)
//   - Protect escalation (AllocationProtect != Protect, indicating VirtualProtectEx)
func (s *ProcessScanner) AuditPermissions(ctx context.Context) ([]PermissionIssue, error) {
	issues := make([]PermissionIssue, 0)

	for _, r := range s.regions {
		prot := Protect(r.Protect)

		// W^X violation
		if prot.IsWX() {
			issues = append(issues, PermissionIssue{
				ProcessID:     s.pid,
				BaseAddress:   r.BaseAddress,
				RegionSize:    r.RegionSize,
				ActualProtect: r.Protect,
				IssueType:     "wx_violation",
				Severity:      SevHigh,
			})
		}

		// Protect escalation: current protect differs from allocation protect
		if r.AllocationProtect != 0 && r.Protect != r.AllocationProtect {
			allocProt := Protect(r.AllocationProtect)
			// Only flag if the change added execute permission
			if !allocProt.HasExecute() && prot.HasExecute() {
				issues = append(issues, PermissionIssue{
					ProcessID:       s.pid,
					BaseAddress:     r.BaseAddress,
					RegionSize:      r.RegionSize,
					ExpectedProtect: r.AllocationProtect,
					ActualProtect:   r.Protect,
					IssueType:       "protect_escalation",
					Severity:        SevCritical,
				})
			}
		}
	}

	return issues, nil
}

// calculateEntropy computes the Shannon entropy of a byte slice.
func calculateEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	freq := make(map[byte]float64)
	for _, b := range data {
		freq[b]++
	}
	var entropy float64
	length := float64(len(data))
	for _, count := range freq {
		p := count / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// DetectShellcode finds executable memory regions that are not backed by any
// loaded module -- a strong indicator of injected code or shellcode.
func (s *ProcessScanner) DetectShellcode(ctx context.Context) ([]ShellcodeInfo, error) {
	var results []ShellcodeInfo

	for _, r := range s.regions {
		prot := Protect(r.Protect)
		if !prot.HasExecute() {
			continue
		}

		// Skip MEM_IMAGE regions (they map to legitimate modules)
		if r.Type == MEM_IMAGE {
			continue
		}

		// Check if this region falls within a known module's address range
		if s.modRanges.Contains(r.BaseAddress) {
			continue
		}

		entry := ShellcodeInfo{
			ProcessID:   s.pid,
			BaseAddress: r.BaseAddress,
			RegionSize:  r.RegionSize,
			Protect:     r.Protect,
			Type:        r.Type,
			Severity:    SevCritical,
		}

		// Read content for entropy analysis (first 4KB)
		data, err := ReadProcessMemory(s.pid, r.BaseAddress, min(r.RegionSize, 4096))
		if err == nil && len(data) > 0 {
			entry.Entropy = calculateEntropy(data)
		}

		// Determine reason
		if r.Type == MEM_PRIVATE {
			entry.Reason = "private_executable"
		} else if r.Type == MEM_MAPPED {
			entry.Reason = "mapped_executable"
		} else {
			entry.Reason = "unknown_executable"
		}

		if entry.Entropy > 7.0 {
			entry.Reason = "high_entropy_executable"
			entry.Severity = SevCritical
		}

		results = append(results, entry)
	}

	return results, nil
}

func min(a, b uintptr) uintptr {
	if a < b {
		return a
	}
	return b
}

func max(a, b uintptr) uintptr {
	if a > b {
		return a
	}
	return b
}

// Hook pattern descriptions.
const (
	hookJmpRel32       = "jmp_rel32"
	hookCallRel32      = "call_rel32"
	hookJmpRipOff      = "jmp_rip_off"
	hookPushImm32Ret   = "push_imm32_ret"
	hookMovRaxImm64Jmp = "mov_rax_imm64_jmp_rax"
	hookMovR11Imm64Jmp = "mov_r11_imm64_jmp_r11"
	hookHotpatch       = "hotpatch_push_imm32_ret"
	hookIndirectJmp    = "jmp_imm"
)

// matchHookPatterns checks the bytes at the given address against all known
// inline hook patterns. Returns the hook type and target address if detected.
func matchHookPatterns(code []byte, addr uintptr, is64Bit bool) (hookType string, target uintptr, matched bool) {
	if len(code) < 5 {
		return "", 0, false
	}

	// jmp rel32 (0xE9 + 4-byte signed offset)
	if code[0] == 0xE9 && len(code) >= 5 {
		offset := int32(binary.LittleEndian.Uint32(code[1:5]))
		target := uintptr(int64(addr) + int64(offset) + 5)
		return hookJmpRel32, target, true
	}

	// call rel32 (0xE8 + 4-byte signed offset)
	if code[0] == 0xE8 && len(code) >= 5 {
		offset := int32(binary.LittleEndian.Uint32(code[1:5]))
		target := uintptr(int64(addr) + int64(offset) + 5)
		return hookCallRel32, target, true
	}

	if is64Bit {
		// jmp [rip+off] (0xFF 0x25 + 4-byte offset) — x64 indirect jmp via RIP
		if len(code) >= 6 && code[0] == 0xFF && code[1] == 0x25 {
			offset := int32(binary.LittleEndian.Uint32(code[2:6]))
			ptrAddr := uintptr(int64(addr) + int64(offset) + 6)
			return hookJmpRipOff, ptrAddr, true
		}

		// mov rax, imm64; jmp rax (48 B8 + 8-byte imm + FF E0) — 12 bytes
		if len(code) >= 12 && code[0] == 0x48 && code[1] == 0xB8 &&
			code[10] == 0xFF && code[11] == 0xE0 {
			target := uintptr(binary.LittleEndian.Uint64(code[2:10]))
			return hookMovRaxImm64Jmp, target, true
		}

		// mov r11, imm64; jmp r11 (49 BB + 8-byte imm + 41 FF E3) — 13 bytes
		if len(code) >= 13 && code[0] == 0x49 && code[1] == 0xBB &&
			code[10] == 0x41 && code[11] == 0xFF && code[12] == 0xE3 {
			target := uintptr(binary.LittleEndian.Uint64(code[2:10]))
			return hookMovR11Imm64Jmp, target, true
		}
	} else {
		// push imm32; ret (68 + 4-byte value + C3) — x86, 6 bytes
		if len(code) >= 6 && code[0] == 0x68 && code[5] == 0xC3 {
			target := uintptr(binary.LittleEndian.Uint32(code[1:5]))
			return hookPushImm32Ret, target, true
		}

		// Hotpatch: mov edi, edi; push imm32; ret (8B FF 68 + 4-byte + C3) — 8 bytes
		if len(code) >= 8 && code[0] == 0x8B && code[1] == 0xFF &&
			code[2] == 0x68 && code[7] == 0xC3 {
			target := uintptr(binary.LittleEndian.Uint32(code[3:7]))
			return hookHotpatch, target, true
		}

		// jmp [imm] (FF 25 + 4-byte absolute address) — x86 indirect jmp, 6 bytes
		if len(code) >= 6 && code[0] == 0xFF && code[1] == 0x25 {
			target := uintptr(binary.LittleEndian.Uint32(code[2:6]))
			return hookIndirectJmp, target, true
		}
	}

	return "", 0, false
}

// readModuleSectionUsingModBase reads a PE section by name from the running process,
// using the actual module base address (mod.Base) for correct ASLR handling.
func (s *ProcessScanner) readModuleSectionUsingModBase(mod process.ModuleInfo, peFile *pefile.File, sectionName string) (uintptr, []byte, error) {
	for _, sec := range peFile.Sections {
		name := string(bytes.TrimRight(sec.Name[:], "\x00"))
		if name != sectionName {
			continue
		}

		sectionAddr := uintptr(mod.Base) + uintptr(sec.VirtualAddress)
		sectionSize := uintptr(max(uintptr(sec.VirtualSize), uintptr(sec.SizeOfRawData)))
		data, err := ReadProcessMemory(s.pid, sectionAddr, sectionSize)
		if err != nil {
			return 0, nil, fmt.Errorf("read section %s failed: %w", sectionName, err)
		}
		return sectionAddr, data, nil
	}
	return 0, nil, fmt.Errorf("section %s not found", sectionName)
}

// DetectHooks scans loaded modules for inline function hooks by comparing
// in-memory function entry bytes against known hook patterns.
// PE files are parsed from disk; function entry bytes are read from the
// running process's .text section in a single batch per module.
func (s *ProcessScanner) DetectHooks(ctx context.Context) ([]HookInfo, error) {
	var hooks []HookInfo

	for _, mod := range s.modules {
		select {
		case <-ctx.Done():
			return hooks, ctx.Err()
		default:
		}

		if mod.Path == "" {
			continue
		}

		peFile, err := pefile.Open(mod.Path)
		if err != nil {
			continue
		}

		exports, err := peFile.Exports()
		if err != nil || exports == nil {
			continue
		}

		// Get the data directory for forwarder detection
		var exportDirVA uint32
		var exportDirSize uint32
		if peFile.OptionalHeader64 != nil {
			exportDirVA = peFile.OptionalHeader64.DataDirectory[0].VirtualAddress
			exportDirSize = peFile.OptionalHeader64.DataDirectory[0].Size
		} else if peFile.OptionalHeader32 != nil {
			exportDirVA = peFile.OptionalHeader32.DataDirectory[0].VirtualAddress
			exportDirSize = peFile.OptionalHeader32.DataDirectory[0].Size
		}

		// Batch-read the .text section once using the ACTUAL module base address
		textBase, textData, err := s.readModuleSectionUsingModBase(mod, peFile, ".text")
		if err != nil {
			continue
		}

		is64Bit := peFile.Is64

		for _, fn := range exports.Functions {
			// Skip forwarder exports
			if fn.Address >= exportDirVA && fn.Address < exportDirVA+exportDirSize {
				continue
			}

			fnAddr := uintptr(mod.Base) + uintptr(fn.Address)

			if fnAddr < textBase {
				continue
			}
			offset := fnAddr - textBase
			if offset >= uintptr(len(textData)) {
				continue
			}

			maxRead := uintptr(20)
			if offset+maxRead > uintptr(len(textData)) {
				maxRead = uintptr(len(textData)) - offset
			}
			code := textData[offset : offset+maxRead]

			hookType, target, matched := matchHookPatterns(code, fnAddr, is64Bit)
			if matched {
				sev := SevMedium
				if hookType == hookJmpRel32 || hookType == hookMovRaxImm64Jmp {
					sev = SevHigh
				}
				hooks = append(hooks, HookInfo{
					ProcessID:    s.pid,
					ModuleName:   mod.Name,
					FunctionName: fn.Name,
					FunctionAddr: fnAddr,
					HookType:     hookType,
					HookTarget:   target,
					CurrentBytes: code,
					Severity:     sev,
				})
			}
		}

		// IAT detection (optional)
		if s.checkIAT {
			iatHooks, err := s.detectIATHooks(mod, peFile)
			if err == nil {
				hooks = append(hooks, iatHooks...)
			}
		}
	}

	return hooks, nil
}

// findModuleByName finds a loaded module by its DLL name (case-insensitive).
func (s *ProcessScanner) findModuleByName(name string) (process.ModuleInfo, bool) {
	for _, m := range s.modules {
		if strings.EqualFold(m.Name, name) {
			return m, true
		}
	}
	return process.ModuleInfo{}, false
}

// detectIATHooks checks whether imported function pointers in the given module
// have been redirected (IAT hooking).
func (s *ProcessScanner) detectIATHooks(mod process.ModuleInfo, peFile *pefile.File) ([]HookInfo, error) {
	imports, err := peFile.Imports()
	if err != nil || imports == nil {
		return nil, nil
	}

	var hooks []HookInfo

	for _, desc := range imports {
		// Find the DLL that provides these functions
		dllMod, found := s.findModuleByName(desc.DllName)
		if !found {
			continue
		}

		// Parse DLL exports to build the legitimate target map
		dllPe, err := pefile.Open(dllMod.Path)
		if err != nil {
			continue
		}
		dllExports, err := dllPe.Exports()
		if err != nil || dllExports == nil {
			continue
		}

		// Get the DLL export directory range for forwarder detection
		var dllExportDirVA, dllExportDirSize uint32
		if dllPe.OptionalHeader64 != nil {
			dllExportDirVA = dllPe.OptionalHeader64.DataDirectory[0].VirtualAddress
			dllExportDirSize = dllPe.OptionalHeader64.DataDirectory[0].Size
		} else if dllPe.OptionalHeader32 != nil {
			dllExportDirVA = dllPe.OptionalHeader32.DataDirectory[0].VirtualAddress
			dllExportDirSize = dllPe.OptionalHeader32.DataDirectory[0].Size
		}

		exportTargets := make(map[uintptr]string)
		for _, fn := range dllExports.Functions {
			// Skip forwarder exports — their "address" is an RVA to a forwarder string
			// inside the export directory, not actual executable code.
			if dllExportDirSize > 0 && fn.Address >= dllExportDirVA && fn.Address < dllExportDirVA+dllExportDirSize {
				continue
			}
			exportTargets[uintptr(dllMod.Base)+uintptr(fn.Address)] = fn.Name
		}

		// Get the import directory's FirstThunk (IAT) RVA
		var importDirVAddr, importDirSize uint32
		if peFile.OptionalHeader64 != nil {
			importDirVAddr = peFile.OptionalHeader64.DataDirectory[1].VirtualAddress
			importDirSize = peFile.OptionalHeader64.DataDirectory[1].Size
		} else if peFile.OptionalHeader32 != nil {
			importDirVAddr = peFile.OptionalHeader32.DataDirectory[1].VirtualAddress
			importDirSize = peFile.OptionalHeader32.DataDirectory[1].Size
		} else {
			continue
		}

		if importDirVAddr == 0 {
			continue
		}

		// Read import descriptors from process memory (each 20 bytes)
		iatBase := uintptr(mod.Base) + uintptr(importDirVAddr)
		iatSize := uintptr(importDirSize)
		iatData, err := ReadProcessMemory(s.pid, iatBase, iatSize)
		if err != nil {
			continue
		}

		// Walk IMAGE_IMPORT_DESCRIPTORs in memory (each 20 bytes)
		numDescs := len(iatData) / 20
		for i := 0; i < numDescs; i++ {
			rawDesc := iatData[i*20 : i*20+20]
			nameRVA := binary.LittleEndian.Uint32(rawDesc[12:16])
			firstThunkRVA := binary.LittleEndian.Uint32(rawDesc[16:20])

			if nameRVA == 0 || firstThunkRVA == 0 {
				continue
			}

			// Read the IAT entries from process memory
			var iatEntrySize uintptr
			var entrySize int
			if peFile.Is64 {
				entrySize = 8
				iatEntrySize = uintptr(len(desc.Functions) * 8)
			} else {
				entrySize = 4
				iatEntrySize = uintptr(len(desc.Functions) * 4)
			}

			if iatEntrySize == 0 {
				continue
			}

			iatEntryBase := uintptr(mod.Base) + uintptr(firstThunkRVA)
			iatEntries, err := ReadProcessMemory(s.pid, iatEntryBase, iatEntrySize)
			if err != nil {
				continue
			}

			for j, fn := range desc.Functions {
				var entryAddr uintptr
				if peFile.Is64 {
					off := j * entrySize
					if off+entrySize > len(iatEntries) {
						break
					}
					entryAddr = uintptr(binary.LittleEndian.Uint64(iatEntries[off:]))
				} else {
					off := j * entrySize
					if off+entrySize > len(iatEntries) {
						break
					}
					entryAddr = uintptr(binary.LittleEndian.Uint32(iatEntries[off:]))
				}

				if entryAddr == 0 {
					continue
				}

				// Check if the IAT entry matches a known export
				if _, known := exportTargets[entryAddr]; !known {
					// Allow addresses within any loaded module's range.
					// This covers forwarded exports (e.g. kernel32!HeapAlloc -> ntdll)
					// and internal module references that aren't listed as exports.
					if s.modRanges.Contains(entryAddr) {
						continue
					}

					funcName := fn.Name
					if funcName == "" {
						funcName = fmt.Sprintf("ordinal_%d", fn.Ordinal)
					}

					hooks = append(hooks, HookInfo{
						ProcessID:    s.pid,
						ModuleName:   dllMod.Name,
						FunctionName: funcName,
						FunctionAddr: iatEntryBase + uintptr(j)*uintptr(entrySize),
						HookType:     "iat",
						HookTarget:   entryAddr,
						Severity:     SevCritical,
					})
				}
			}
		}
	}

	return hooks, nil
}
