//go:build windows

package memscan

import (
	"os"
	"testing"

	"github.com/kitsch-9527/wcorefx/process"
)

func TestSeverityString(t *testing.T) {
	tests := []struct {
		severity Severity
		want     string
	}{
		{SeverityInfo, "info"},
		{SeverityLow, "low"},
		{SeverityMedium, "medium"},
		{SeverityHigh, "high"},
		{SeverityCritical, "critical"},
		{Severity(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.severity.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestEntropy(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want float64
	}{
		{"no data", nil, 0},
		{"one value", []byte{7, 7, 7, 7}, 0},
		{"two values in equal parts", []byte{0, 1, 0, 1}, 1},
		{"four values in equal parts", []byte{0, 1, 2, 3}, 2},
		{"every value", sequence(256), 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := entropy(tt.data); got-tt.want > 1e-9 || tt.want-got > 1e-9 {
				t.Errorf("entropy() = %v, want %v", got, tt.want)
			}
		})
	}
}

// sequence returns the numbers from 0 to n-1 as bytes.
func sequence(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i)
	}
	return data
}

func TestModuleRanges(t *testing.T) {
	modules := []process.Module{
		// The list is not in the order of the addresses, and the module
		// without a size cannot be located.
		{Base: 0x7ffa0000, Size: 0x10000, Name: "second.dll"},
		{Base: 0x140000000, Size: 0x8000, Name: "third.exe"},
		{Base: 0x400000, Size: 0, Name: "unknown.dll"},
		{Base: 0x10000000, Size: 0x1000, Name: "first.dll"},
	}
	ranges := newModuleRanges(modules)

	tests := []struct {
		name    string
		address uint64
		want    string
	}{
		{"the first byte of a module", 0x10000000, "first.dll"},
		{"inside a module", 0x10000fff, "first.dll"},
		{"the byte behind a module", 0x10001000, ""},
		{"an address before the first module", 0xf0000, ""},
		{"a module above 4 GiB", 0x140007fff, "third.exe"},
		{"an address beyond every module", 0x140008000, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			module, ok := ranges.find(tt.address)
			if tt.want == "" {
				if ok {
					t.Errorf("find(%#x) = %q, want no module", tt.address, module.Name)
				}
				return
			}
			if !ok || module.Name != tt.want {
				t.Errorf("find(%#x) = %q, %v; want %q", tt.address, module.Name, ok, tt.want)
			}
			if !ranges.contains(tt.address) {
				t.Errorf("contains(%#x) = false, want true", tt.address)
			}
		})
	}

	if got := newModuleRanges(nil); len(got) != 0 {
		t.Errorf("newModuleRanges(nil) has %d modules, want none", len(got))
	}
}

func TestPermissionIssues(t *testing.T) {
	s := &Scanner{regions: []process.Region{
		// Writable and executable at once.
		{Address: 0x100000, Size: 0x1000, Protect: process.ProtectExecuteReadWrite, AllocationProtect: process.ProtectExecuteReadWrite},
		// Executable after it was read and written.
		{Address: 0x200000, Size: 0x1000, Protect: process.ProtectExecuteReadWrite, AllocationProtect: process.ProtectReadWrite},
		// Executable after it was reserved without a protection.
		{Address: 0x300000, Size: 0x1000, Protect: process.ProtectExecuteRead, AllocationProtect: 0},
		// Readable where it was writable: no code can run there.
		{Address: 0x400000, Size: 0x1000, Protect: process.ProtectReadOnly, AllocationProtect: process.ProtectReadWrite},
		// A change that takes no protection away.
		{Address: 0x500000, Size: 0x1000, Protect: process.ProtectReadOnly, AllocationProtect: process.ProtectNoAccess},
	}}
	issues := s.PermissionIssues()
	want := []PermissionIssue{
		{Address: 0x100000, Size: 0x1000, Protect: process.ProtectExecuteReadWrite, Type: IssueWritableExecutable, Severity: SeverityHigh},
		{Address: 0x200000, Size: 0x1000, Protect: process.ProtectExecuteReadWrite, Type: IssueWritableExecutable, Severity: SeverityHigh},
		{Address: 0x200000, Size: 0x1000, Protect: process.ProtectExecuteReadWrite, AllocationProtect: process.ProtectReadWrite, Type: IssueExecuteAdded, Severity: SeverityCritical},
	}
	if len(issues) != len(want) {
		t.Fatalf("PermissionIssues() returned %d issues, want %d: %+v", len(issues), len(want), issues)
	}
	for i := range want {
		if issues[i] != want[i] {
			t.Errorf("PermissionIssues()[%d] = %+v, want %+v", i, issues[i], want[i])
		}
	}
}

func TestNewScanner(t *testing.T) {
	p, err := process.Open(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Open() of the test process failed: %v", err)
	}
	defer p.Close()

	s, err := NewScanner(p)
	if err != nil {
		t.Fatalf("NewScanner() failed: %v", err)
	}
	if s.PID() != p.PID() {
		t.Errorf("PID() = %d, want %d", s.PID(), p.PID())
	}
	if len(s.Regions()) == 0 {
		t.Fatal("Regions() returned no region")
	}
	// The snapshot belongs to the scanner.
	regions := s.Regions()
	regions[0].Size = 0
	if s.Regions()[0].Size == 0 {
		t.Error("the result of Regions() changes the snapshot")
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close() failed: %v", err)
	}
	// Close of a scanner that released the memory reports no error.
	if err := s.Close(); err != nil {
		t.Errorf("Close() after Close failed: %v", err)
	}
}

func TestNewScannerWithIATHooks(t *testing.T) {
	p, err := process.Open(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Open() of the test process failed: %v", err)
	}
	defer p.Close()

	s, err := NewScanner(p, WithIATHooks())
	if err != nil {
		t.Fatalf("NewScanner() failed: %v", err)
	}
	defer s.Close()
	if !s.examineImports {
		t.Error("WithIATHooks() did not turn the examination of the import entries on")
	}
}

func TestScannerFindings(t *testing.T) {
	p, err := process.Open(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Open() of the test process failed: %v", err)
	}
	defer p.Close()
	s, err := NewScanner(p, WithIATHooks())
	if err != nil {
		t.Fatalf("NewScanner() failed: %v", err)
	}
	defer s.Close()

	// A program that Go builds may have memory that stands out, and it
	// may have none. What the examinations report, though, must lie in the
	// process and say what it is.
	for _, finding := range s.Shellcode() {
		if finding.Address == 0 || finding.Size == 0 {
			t.Errorf("Shellcode() reported %+v, want a region of the process", finding)
		}
		if finding.Type == process.TypeImage {
			t.Errorf("Shellcode() reported the image at %#x, want memory outside every module", finding.Address)
		}
		if !finding.Protect.Executable() {
			t.Errorf("Shellcode() reported the region at %#x with the protection %v, want executable memory", finding.Address, finding.Protect)
		}
		if s.ranges.contains(uint64(finding.Address)) {
			t.Errorf("Shellcode() reported the region at %#x, which lies in a module", finding.Address)
		}
		if finding.Reason == "" {
			t.Errorf("Shellcode() reported %+v without a reason", finding)
		}
	}

	for _, hook := range s.Hooks() {
		if hook.Module == "" || hook.Function == "" {
			t.Errorf("Hooks() reported %+v, want the module and the function", hook)
		}
		if hook.Address == 0 || hook.Target == 0 {
			t.Errorf("Hooks() reported %+v, want an address and a target", hook)
		}
		module, ok := s.moduleNamed(hook.Module)
		if !ok {
			t.Errorf("Hooks() reported the module %q, which the process has not loaded", hook.Module)
			continue
		}
		if hook.Type != HookImport && (hook.Address < module.Base || hook.Address >= module.Base+uint64(module.Size)) {
			t.Errorf("Hooks() reported %+v, which lies outside the module", hook)
		}
	}
}
