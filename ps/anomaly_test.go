//go:build windows

package ps

import (
	"context"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSeverity_String(t *testing.T) {
	tests := []struct {
		name     string
		sev      Severity
		expected string
	}{
		{"SevInfo", SevInfo, "info"},
		{"SevLow", SevLow, "low"},
		{"SevMedium", SevMedium, "medium"},
		{"SevHigh", SevHigh, "high"},
		{"SevCritical", SevCritical, "critical"},
		{"default", Severity(99), "unknown"},
		{"negative", Severity(-1), "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.sev.String(); got != tt.expected {
				t.Errorf("Severity(%d).String() = %q, want %q", int(tt.sev), got, tt.expected)
			}
		})
	}
}

func TestSeverity_Ordering(t *testing.T) {
	if SevInfo >= SevLow {
		t.Error("SevInfo should be less than SevLow")
	}
	if SevLow >= SevMedium {
		t.Error("SevLow should be less than SevMedium")
	}
	if SevMedium >= SevHigh {
		t.Error("SevMedium should be less than SevHigh")
	}
	if SevHigh >= SevCritical {
		t.Error("SevHigh should be less than SevCritical")
	}
}

func TestSeverity_ZeroValueIsInfo(t *testing.T) {
	var s Severity
	if s != SevInfo {
		t.Errorf("default Severity = %d, want %d (SevInfo)", int(s), int(SevInfo))
	}
}

func TestHookInfo_Fields(t *testing.T) {
	original := []byte{0x8B, 0xFF, 0x55, 0x8B, 0xEC}
	current := []byte{0xE9, 0x00, 0x00, 0x00, 0x00}

	h := HookInfo{
		ProcessID:     4567,
		ModuleName:    "ntdll.dll",
		FunctionName:  "NtCreateFile",
		FunctionAddr:  0x7ffe0300,
		HookType:      "jmp_rel32",
		HookTarget:    0x7ffe0000,
		OriginalBytes: original,
		CurrentBytes:  current,
		Severity:      SevCritical,
	}

	if h.ProcessID != 4567 {
		t.Errorf("ProcessID = %d, want 4567", h.ProcessID)
	}
	if h.ModuleName != "ntdll.dll" {
		t.Errorf("ModuleName = %q, want %q", h.ModuleName, "ntdll.dll")
	}
	if h.FunctionName != "NtCreateFile" {
		t.Errorf("FunctionName = %q, want %q", h.FunctionName, "NtCreateFile")
	}
	if h.FunctionAddr != 0x7ffe0300 {
		t.Errorf("FunctionAddr = %#x, want %#x", h.FunctionAddr, 0x7ffe0300)
	}
	if h.HookType != "jmp_rel32" {
		t.Errorf("HookType = %q, want %q", h.HookType, "jmp_rel32")
	}
	if h.HookTarget != 0x7ffe0000 {
		t.Errorf("HookTarget = %#x, want %#x", h.HookTarget, 0x7ffe0000)
	}
	if len(h.OriginalBytes) != 5 || h.OriginalBytes[0] != 0x8B {
		t.Errorf("OriginalBytes = %v, want [0x8B 0xFF 0x55 0x8B 0xEC]", h.OriginalBytes)
	}
	if len(h.CurrentBytes) != 5 || h.CurrentBytes[0] != 0xE9 {
		t.Errorf("CurrentBytes = %v, want [0xE9 0x00 0x00 0x00 0x00]", h.CurrentBytes)
	}
	if h.Severity != SevCritical {
		t.Errorf("Severity = %d, want SevCritical", int(h.Severity))
	}
}

func TestHookInfo_ZeroValues(t *testing.T) {
	var h HookInfo
	if h.ProcessID != 0 {
		t.Error("ProcessID should be 0")
	}
	if h.ModuleName != "" {
		t.Error("ModuleName should be empty")
	}
	if h.FunctionName != "" {
		t.Error("FunctionName should be empty")
	}
	if h.FunctionAddr != 0 {
		t.Error("FunctionAddr should be 0")
	}
	if h.HookType != "" {
		t.Error("HookType should be empty")
	}
	if h.HookTarget != 0 {
		t.Error("HookTarget should be 0")
	}
	if h.OriginalBytes != nil {
		t.Error("OriginalBytes should be nil")
	}
	if h.CurrentBytes != nil {
		t.Error("CurrentBytes should be nil")
	}
	if h.Severity != 0 {
		t.Error("Severity should be 0 (SevInfo)")
	}
}

func TestShellcodeInfo_Fields(t *testing.T) {
	sc := ShellcodeInfo{
		ProcessID:   7890,
		BaseAddress: 0x1a0000,
		RegionSize:  0x1000,
		Protect:     0x40,
		Type:        0x20000,
		Entropy:     6.5,
		Reason:      "private_executable",
		Severity:    SevCritical,
	}

	if sc.ProcessID != 7890 {
		t.Errorf("ProcessID = %d, want 7890", sc.ProcessID)
	}
	if sc.BaseAddress != 0x1a0000 {
		t.Errorf("BaseAddress = %#x, want %#x", sc.BaseAddress, 0x1a0000)
	}
	if sc.RegionSize != 0x1000 {
		t.Errorf("RegionSize = %#x, want %#x", sc.RegionSize, 0x1000)
	}
	if sc.Protect != 0x40 {
		t.Errorf("Protect = %#x, want %#x", sc.Protect, 0x40)
	}
	if sc.Type != 0x20000 {
		t.Errorf("Type = %#x, want %#x", sc.Type, 0x20000)
	}
	if sc.Entropy != 6.5 {
		t.Errorf("Entropy = %f, want 6.5", sc.Entropy)
	}
	if sc.Reason != "private_executable" {
		t.Errorf("Reason = %q, want %q", sc.Reason, "private_executable")
	}
	if sc.Severity != SevCritical {
		t.Errorf("Severity = %d, want SevCritical", int(sc.Severity))
	}
}

func TestShellcodeInfo_ZeroValues(t *testing.T) {
	var sc ShellcodeInfo
	if sc.ProcessID != 0 {
		t.Error("ProcessID should be 0")
	}
	if sc.BaseAddress != 0 {
		t.Error("BaseAddress should be 0")
	}
	if sc.RegionSize != 0 {
		t.Error("RegionSize should be 0")
	}
	if sc.Protect != 0 {
		t.Error("Protect should be 0")
	}
	if sc.Type != 0 {
		t.Error("Type should be 0")
	}
	if sc.Entropy != 0.0 {
		t.Error("Entropy should be 0.0")
	}
	if sc.Reason != "" {
		t.Error("Reason should be empty")
	}
	if sc.Severity != 0 {
		t.Error("Severity should be 0 (SevInfo)")
	}
}

func TestPermissionIssue_Fields(t *testing.T) {
	pi := PermissionIssue{
		ProcessID:       3333,
		BaseAddress:     0x7ffe0000,
		RegionSize:      0x2000,
		ExpectedProtect: 0x20,
		ActualProtect:   0x40,
		IssueType:       "wx_violation",
		Severity:        SevHigh,
	}

	if pi.ProcessID != 3333 {
		t.Errorf("ProcessID = %d, want 3333", pi.ProcessID)
	}
	if pi.BaseAddress != 0x7ffe0000 {
		t.Errorf("BaseAddress = %#x, want %#x", pi.BaseAddress, 0x7ffe0000)
	}
	if pi.RegionSize != 0x2000 {
		t.Errorf("RegionSize = %#x, want %#x", pi.RegionSize, 0x2000)
	}
	if pi.ExpectedProtect != 0x20 {
		t.Errorf("ExpectedProtect = %#x, want %#x", pi.ExpectedProtect, 0x20)
	}
	if pi.ActualProtect != 0x40 {
		t.Errorf("ActualProtect = %#x, want %#x", pi.ActualProtect, 0x40)
	}
	if pi.IssueType != "wx_violation" {
		t.Errorf("IssueType = %q, want %q", pi.IssueType, "wx_violation")
	}
	if pi.Severity != SevHigh {
		t.Errorf("Severity = %d, want SevHigh", int(pi.Severity))
	}
}

func TestPermissionIssue_ZeroValues(t *testing.T) {
	var pi PermissionIssue
	if pi.ProcessID != 0 {
		t.Error("ProcessID should be 0")
	}
	if pi.BaseAddress != 0 {
		t.Error("BaseAddress should be 0")
	}
	if pi.RegionSize != 0 {
		t.Error("RegionSize should be 0")
	}
	if pi.ExpectedProtect != 0 {
		t.Error("ExpectedProtect should be 0")
	}
	if pi.ActualProtect != 0 {
		t.Error("ActualProtect should be 0")
	}
	if pi.IssueType != "" {
		t.Error("IssueType should be empty")
	}
	if pi.Severity != 0 {
		t.Error("Severity should be 0 (SevInfo)")
	}
}

func TestStructSizes(t *testing.T) {
	tests := []struct {
		name string
		size uintptr
	}{
		{"HookInfo", unsafe.Sizeof(HookInfo{})},
		{"ShellcodeInfo", unsafe.Sizeof(ShellcodeInfo{})},
		{"PermissionIssue", unsafe.Sizeof(PermissionIssue{})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.size == 0 {
				t.Errorf("%s has zero size", tt.name)
			}
			t.Logf("sizeof(%s) = %d", tt.name, tt.size)
		})
	}
}

func TestNewModuleRangeSet_SortsByBase(t *testing.T) {
	modules := []ModuleInfo{
		{Base: windows.Handle(0x7fff0000), Size: 0x2000, Name: "ntdll.dll"},
		{Base: windows.Handle(0x7ffe0000), Size: 0x1000, Name: "kernel32.dll"},
		{Base: windows.Handle(0x7ffd0000), Size: 0x1000, Name: "user32.dll"},
	}
	mrs := newModuleRangeSet(modules)
	if mrs == nil {
		t.Fatal("newModuleRangeSet returned nil")
	}
	if len(mrs.ranges) != 3 {
		t.Fatalf("expected 3 ranges, got %d", len(mrs.ranges))
	}
	expected := []string{"user32.dll", "kernel32.dll", "ntdll.dll"}
	for i, r := range mrs.ranges {
		if r.mod.Name != expected[i] {
			t.Errorf("ranges[%d].mod.Name = %q, want %q", i, r.mod.Name, expected[i])
		}
	}
}

func TestModuleRangeSet_Find_ExistingAddress(t *testing.T) {
	modules := []ModuleInfo{
		{Base: windows.Handle(0x7ffe0000), Size: 0x1000, Name: "kernel32.dll"},
		{Base: windows.Handle(0x7fff0000), Size: 0x2000, Name: "ntdll.dll"},
	}
	mrs := newModuleRangeSet(modules)

	// Address in the middle of kernel32
	mod, ok := mrs.Find(uintptr(0x7ffe0500))
	if !ok {
		t.Fatal("Find(0x7ffe0500) returned ok=false, want true")
	}
	if mod.Name != "kernel32.dll" {
		t.Errorf("Find(0x7ffe0500) returned mod.Name = %q, want %q", mod.Name, "kernel32.dll")
	}

	// Address at exact base (inclusive)
	mod, ok = mrs.Find(uintptr(0x7fff0000))
	if !ok {
		t.Fatal("Find(0x7fff0000) returned ok=false, want true")
	}
	if mod.Name != "ntdll.dll" {
		t.Errorf("Find(0x7fff0000) returned mod.Name = %q, want %q", mod.Name, "ntdll.dll")
	}
}

func TestModuleRangeSet_Find_NonExistingAddress(t *testing.T) {
	modules := []ModuleInfo{
		{Base: windows.Handle(0x7ffe0000), Size: 0x1000, Name: "kernel32.dll"},
		{Base: windows.Handle(0x7fff0000), Size: 0x2000, Name: "ntdll.dll"},
	}
	mrs := newModuleRangeSet(modules)

	// Address below all ranges
	_, ok := mrs.Find(uintptr(0x7ffd0000))
	if ok {
		t.Error("Find(0x7ffd0000) returned ok=true, want false")
	}

	// Address at end (exclusive boundary)
	_, ok = mrs.Find(uintptr(0x7ffe1000))
	if ok {
		t.Error("Find(0x7ffe1000 = kernel32 end) returned ok=true, want false")
	}

	// Address between ranges
	_, ok = mrs.Find(uintptr(0x7ffe2000))
	if ok {
		t.Error("Find(0x7ffe2000) returned ok=true, want false")
	}

	// Address above all ranges
	_, ok = mrs.Find(uintptr(0x7fff2000))
	if ok {
		t.Error("Find(0x7fff2000 = ntdll end) returned ok=true, want false")
	}
}

func TestModuleRangeSet_Contains(t *testing.T) {
	modules := []ModuleInfo{
		{Base: windows.Handle(0x7ffe0000), Size: 0x1000, Name: "kernel32.dll"},
	}
	mrs := newModuleRangeSet(modules)

	if !mrs.Contains(uintptr(0x7ffe0000)) {
		t.Error("Contains(0x7ffe0000 = base) = false, want true")
	}
	if !mrs.Contains(uintptr(0x7ffe0fff)) {
		t.Error("Contains(0x7ffe0fff = inside) = false, want true")
	}
	if mrs.Contains(uintptr(0x7ffe1000)) {
		t.Error("Contains(0x7ffe1000 = end) = true, want false")
	}
	if mrs.Contains(uintptr(0x7ff00000)) {
		t.Error("Contains(0x7ff00000 = outside) = true, want false")
	}
}

func TestNewModuleRangeSet_SkipsZeroSize(t *testing.T) {
	modules := []ModuleInfo{
		{Base: windows.Handle(0x7ffe0000), Size: 0x1000, Name: "kernel32.dll"},
		{Base: windows.Handle(0x7fff0000), Size: 0, Name: "empty.dll"},
	}
	mrs := newModuleRangeSet(modules)
	if len(mrs.ranges) != 1 {
		t.Fatalf("expected 1 range (got %d)", len(mrs.ranges))
	}
	if mrs.ranges[0].mod.Name != "kernel32.dll" {
		t.Errorf("unexpected module: %q", mrs.ranges[0].mod.Name)
	}
}

func TestNewModuleRangeSet_EmptyList(t *testing.T) {
	mrs := newModuleRangeSet(nil)
	if mrs == nil {
		t.Fatal("newModuleRangeSet(nil) returned nil")
	}
	if len(mrs.ranges) != 0 {
		t.Errorf("expected 0 ranges, got %d", len(mrs.ranges))
	}

	_, ok := mrs.Find(uintptr(0x1000))
	if ok {
		t.Error("Find on empty set returned ok=true")
	}
	if mrs.Contains(uintptr(0x1000)) {
		t.Error("Contains on empty set returned true")
	}
}

func TestScannerOption_WithIATCheckReturnsNonNil(t *testing.T) {
	opt := WithIATCheck()
	if opt == nil {
		t.Fatal("WithIATCheck() returned nil")
	}
}

func TestScannerOption_Type(t *testing.T) {
	// Verify ScannerOption is a function type by checking WithIATCheck() return
	// is callable and of the expected function signature.
	opt := WithIATCheck()
	if opt == nil {
		t.Fatal("WithIATCheck() returned nil")
	}
	// Type-check via conversion
	var f ScannerOption = opt
	if f == nil {
		t.Fatal("type conversion resulted in nil")
	}
}

func TestNewProcessScanner_Success(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	if s.pid != pid {
		t.Errorf("s.pid = %d, want %d", s.pid, pid)
	}
	if s.h == 0 {
		t.Error("s.h is zero (invalid handle)")
	}
	if len(s.modules) == 0 {
		t.Error("s.modules is empty, expected at least one loaded module")
	}
	if s.modRanges == nil {
		t.Fatal("s.modRanges is nil")
	}
	if len(s.regions) == 0 {
		t.Error("s.regions is empty, expected at least one committed region")
	}
}

func TestNewProcessScanner_RegionsPopulated(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	if len(s.regions) == 0 {
		t.Fatal("scanAllRegions should populate at least one committed region")
	}

	// Verify every region has MemCommit state (scanAllRegions only collects committed regions)
	for i, r := range s.regions {
		if r.State != MemCommit {
			t.Errorf("regions[%d].State = 0x%X, want 0x%X (MemCommit)", i, r.State, MemCommit)
		}
		if r.RegionSize == 0 {
			t.Errorf("regions[%d].RegionSize is 0", i)
		}
	}
	t.Logf("scanner captured %d committed memory regions", len(s.regions))
}

func TestNewProcessScanner_WithIATCheck(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid, WithIATCheck())
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	if !s.checkIAT {
		t.Error("WithIATCheck option did not set s.checkIAT to true")
	}
}

func TestNewProcessScanner_InvalidPID(t *testing.T) {
	_, err := NewProcessScanner(context.Background(), 0xFFFFFFFF)
	if err == nil {
		t.Fatal("NewProcessScanner with invalid PID: expected error, got nil")
	}
	t.Logf("Got expected error for invalid PID: %v", err)
}

func TestProcessScanner_Close(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}

	err = s.Close()
	if err != nil {
		t.Errorf("Close() failed: %v", err)
	}
}

func TestProcessScanner_CloseTwice(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("first Close() failed: %v", err)
	}

	err = s.Close()
	if err == nil {
		t.Error("second Close() expected error (handle already closed), got nil")
	}
	t.Logf("Got expected error on second Close(): %v", err)
}
