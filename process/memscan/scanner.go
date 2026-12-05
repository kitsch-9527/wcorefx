//go:build windows

// Package memscan examines the memory of a running process for code that
// does not belong to its modules: memory that the process runs without a
// module behind it, and functions that lead somewhere else.
//
// NewScanner takes a snapshot of the memory of a process, and the methods
// examine it:
//
//	s, err := memscan.NewScanner(p)
//	if err != nil {
//		return err
//	}
//	defer s.Close()
//	for _, hook := range s.Hooks() {
//		fmt.Println(hook.Module, hook.Function, hook.Type)
//	}
//
// The findings are signs, not proof: a debugger, a hooking library and
// legitimate software that generates code leave the same signs.
package memscan

import (
	"fmt"
	"math"
	"sort"

	"github.com/kitsch-9527/wcorefx/process"
)

// Scanner holds a snapshot of the memory of a process and examines it.
type Scanner struct {
	// memory reads the memory of the process.
	memory *process.Memory
	// modules lists the modules that the process had loaded, and ranges
	// locates them.
	modules []process.Module
	ranges  moduleRanges
	// regions holds the memory regions as they were when NewScanner ran.
	regions []process.Region
	// examineImports says whether Hooks also examines the import entries.
	examineImports bool
}

// Option configures a Scanner.
type Option func(*Scanner)

// WithIATHooks makes Hooks also report the import entries that lead outside
// every module that the process has loaded. It reads and compares the import
// entries of every module, which takes longer than the other examinations.
func WithIATHooks() Option {
	return func(s *Scanner) {
		s.examineImports = true
	}
}

// NewScanner opens the memory of the process p and takes a snapshot of its
// memory regions and of its modules. The caller closes the scanner.
func NewScanner(p *process.Process, opts ...Option) (*Scanner, error) {
	memory, err := p.Memory()
	if err != nil {
		return nil, err
	}
	modules, err := p.Modules()
	if err != nil {
		memory.Close()
		return nil, fmt.Errorf("list the modules of process %d: %w", p.PID(), err)
	}

	s := &Scanner{memory: memory, modules: modules, ranges: newModuleRanges(modules)}
	for _, opt := range opts {
		opt(s)
	}
	if s.regions, err = memory.Regions(); err != nil {
		memory.Close()
		return nil, err
	}
	return s, nil
}

// PID returns the process ID of the process that s examines.
func (s *Scanner) PID() uint32 {
	return s.memory.PID()
}

// Close releases the handle through which s read the memory.
func (s *Scanner) Close() error {
	return s.memory.Close()
}

// Regions returns the committed memory regions of the process as they were
// when NewScanner ran.
func (s *Scanner) Regions() []process.Region {
	return append([]process.Region(nil), s.regions...)
}

// PermissionIssues returns the memory regions whose protection stands out:
// memory that the process can change and run, and memory that became
// executable after it was allocated.
func (s *Scanner) PermissionIssues() []PermissionIssue {
	var issues []PermissionIssue
	for _, region := range s.regions {
		if region.Protect.Executable() && region.Protect.Writable() {
			issues = append(issues, PermissionIssue{
				Address:  region.Address,
				Size:     region.Size,
				Protect:  region.Protect,
				Type:     IssueWritableExecutable,
				Severity: SeverityHigh,
			})
		}
		// A protection that differs from the one at allocation shows a
		// call that changed it; only a change that makes the memory
		// executable stands out.
		if region.AllocationProtect != 0 && region.Protect != region.AllocationProtect &&
			!region.AllocationProtect.Executable() && region.Protect.Executable() {
			issues = append(issues, PermissionIssue{
				Address:           region.Address,
				Size:              region.Size,
				Protect:           region.Protect,
				AllocationProtect: region.AllocationProtect,
				Type:              IssueExecuteAdded,
				Severity:          SeverityCritical,
			})
		}
	}
	return issues
}

const (
	// entropySampleSize is the number of bytes at the start of a region
	// from which the entropy is computed.
	entropySampleSize = 4096
	// highEntropy is the entropy in bits per byte above which content
	// looks packed or encrypted.
	highEntropy = 7.0
)

// Shellcode returns the executable memory regions that lie in no module of
// the process.
func (s *Scanner) Shellcode() []Shellcode {
	var findings []Shellcode
	for _, region := range s.regions {
		// The image of a module is code that belongs to the process.
		if !region.Protect.Executable() || region.Type == process.TypeImage || s.ranges.contains(uint64(region.Address)) {
			continue
		}
		finding := Shellcode{
			Address:  region.Address,
			Size:     region.Size,
			Protect:  region.Protect,
			Type:     region.Type,
			Severity: SeverityCritical,
		}
		switch region.Type {
		case process.TypePrivate:
			finding.Reason = ShellcodePrivate
		case process.TypeMapped:
			finding.Reason = ShellcodeMapped
		default:
			finding.Reason = ShellcodeOther
		}
		data, err := s.readAt(uint64(region.Address), int(minUintptr(region.Size, entropySampleSize)))
		if err == nil && entropy(data) > highEntropy {
			finding.Reason = ShellcodeHighEntropy
		}
		finding.Entropy = entropy(data)
		findings = append(findings, finding)
	}
	return findings
}

// readAt returns the size bytes of the process that lie at address, which is
// an address of the process and not of the scanner.
func (s *Scanner) readAt(address uint64, size int) ([]byte, error) {
	buffer := make([]byte, size)
	if _, err := s.memory.ReadAt(buffer, int64(address)); err != nil {
		return nil, err
	}
	return buffer, nil
}

// entropy returns the Shannon entropy of data in bits per byte.
func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var entropy float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(data))
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// minInt returns the smaller of a and b.
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// minUintptr returns the smaller of a and b.
func minUintptr(a, b uintptr) uintptr {
	if a < b {
		return a
	}
	return b
}

// moduleRanges locates the module that an address lies in. The modules are
// sorted by their base address. Addresses are those of the process, which
// has 64 bits under a 32-bit scanner too.
type moduleRanges []process.Module

// newModuleRanges returns the modules with a known size, sorted by their
// base address.
func newModuleRanges(modules []process.Module) moduleRanges {
	var ranges moduleRanges
	for _, module := range modules {
		if module.Size == 0 {
			continue
		}
		ranges = append(ranges, module)
	}
	sort.Slice(ranges, func(i, j int) bool {
		return ranges[i].Base < ranges[j].Base
	})
	return ranges
}

// find returns the module that the address lies in.
func (r moduleRanges) find(address uint64) (process.Module, bool) {
	i := sort.Search(len(r), func(i int) bool {
		return address < r[i].Base+uint64(r[i].Size)
	})
	if i < len(r) && address >= r[i].Base {
		return r[i], true
	}
	return process.Module{}, false
}

// contains reports whether a module covers the address.
func (r moduleRanges) contains(address uint64) bool {
	_, ok := r.find(address)
	return ok
}
