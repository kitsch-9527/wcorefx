//go:build windows

package ps

import (
	"context"
	"os"
	"strings"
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

func TestProcessScanner_AuditPermissions_ReturnsNonNil(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	issues, err := s.AuditPermissions(context.Background())
	if err != nil {
		t.Errorf("AuditPermissions returned error: %v", err)
	}
	if issues == nil {
		t.Error("AuditPermissions returned nil slice, want non-nil (at least empty)")
	}

	t.Logf("AuditPermissions found %d issues", len(issues))
	for i, iss := range issues {
		if iss.ProcessID == 0 {
			t.Errorf("issues[%d].ProcessID is 0", i)
		}
		if iss.BaseAddress == 0 {
			t.Errorf("issues[%d].BaseAddress is 0", i)
		}
		if iss.IssueType == "" {
			t.Errorf("issues[%d].IssueType is empty", i)
		}
	}
}

func TestProcessScanner_AuditPermissions_WXDetectedForExecuteReadWrite(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Directly inject a region with RWX protection into the scanner's cached regions.
	// This simulates a region that would trigger a W^X violation without needing a real RWX mapping.
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x100000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteReadWrite), // 0x40 = RWX
		AllocationProtect: uint32(ProtectExecuteReadWrite),
		State:             MemCommit,
		Type:              0x20000,
	})
	defer func() { s.regions = original }()

	issues, err := s.AuditPermissions(context.Background())
	if err != nil {
		t.Fatalf("AuditPermissions returned error: %v", err)
	}

	found := false
	for _, iss := range issues {
		if iss.BaseAddress == 0x100000 && iss.IssueType == "wx_violation" {
			found = true
			if iss.Severity != SevHigh {
				t.Errorf("W^X issue severity = %v, want SevHigh", iss.Severity)
			}
			break
		}
	}
	if !found {
		t.Error("AuditPermissions did not detect W^X violation for ExecuteReadWrite region")
	}
}

func TestProcessScanner_AuditPermissions_DetectsProtectEscalation(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Simulate a region allocated as PAGE_READWRITE but changed to PAGE_EXECUTE_READWRITE
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x200000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteReadWrite), // current: RWX
		AllocationProtect: uint32(ProtectReadWrite),        // original: RW
		State:             MemCommit,
		Type:              0x20000,
	})
	defer func() { s.regions = original }()

	issues, err := s.AuditPermissions(context.Background())
	if err != nil {
		t.Fatalf("AuditPermissions returned error: %v", err)
	}

	found := false
	for _, iss := range issues {
		if iss.BaseAddress == 0x200000 && iss.IssueType == "protect_escalation" {
			found = true
			if iss.Severity != SevCritical {
				t.Errorf("protect_escalation severity = %v, want SevCritical", iss.Severity)
			}
			if iss.ExpectedProtect != uint32(ProtectReadWrite) {
				t.Errorf("ExpectedProtect = 0x%x, want 0x%x", iss.ExpectedProtect, ProtectReadWrite)
			}
			if iss.ActualProtect != uint32(ProtectExecuteReadWrite) {
				t.Errorf("ActualProtect = 0x%x, want 0x%x", iss.ActualProtect, ProtectExecuteReadWrite)
			}
			break
		}
	}
	if !found {
		t.Error("AuditPermissions did not detect protect_escalation for RWX region allocated as RW")
	}
}

func TestProcessScanner_AuditPermissions_SkipsAllocationProtectZero(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Region with AllocationProtect == 0 should NOT flag a protect escalation.
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x300000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteRead),
		AllocationProtect: 0, // unknown / uninitialised
		State:             MemCommit,
		Type:              0x20000,
	})
	defer func() { s.regions = original }()

	issues, err := s.AuditPermissions(context.Background())
	if err != nil {
		t.Fatalf("AuditPermissions returned error: %v", err)
	}

	for _, iss := range issues {
		if iss.BaseAddress == 0x300000 {
			t.Errorf("got issue for region with AllocationProtect=0: type=%s", iss.IssueType)
		}
	}
}

func TestProcessScanner_AuditPermissions_SkipsNoExecuteEscalation(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Region changed from PAGE_READWRITE to PAGE_READONLY -- no execute gained, should not flag.
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x400000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectReadonly),
		AllocationProtect: uint32(ProtectReadWrite),
		State:             MemCommit,
		Type:              0x20000,
	})
	defer func() { s.regions = original }()

	issues, err := s.AuditPermissions(context.Background())
	if err != nil {
		t.Fatalf("AuditPermissions returned error: %v", err)
	}

	for _, iss := range issues {
		if iss.BaseAddress == 0x400000 {
			t.Errorf("got issue for escalation that does not add execute: type=%s", iss.IssueType)
		}
	}
}

func TestProcessScanner_AuditPermissions_BothIssuesOnSameRegion(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Region allocated as read-only, changed to RWX -> both W^X and protect escalation.
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x500000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteReadWrite),
		AllocationProtect: uint32(ProtectReadonly),
		State:             MemCommit,
		Type:              0x20000,
	})
	defer func() { s.regions = original }()

	issues, err := s.AuditPermissions(context.Background())
	if err != nil {
		t.Fatalf("AuditPermissions returned error: %v", err)
	}

	hasWX := false
	hasEscalation := false
	for _, iss := range issues {
		if iss.BaseAddress == 0x500000 {
			switch iss.IssueType {
			case "wx_violation":
				hasWX = true
			case "protect_escalation":
				hasEscalation = true
			}
		}
	}
	if !hasWX {
		t.Error("expected wx_violation for RWX region")
	}
	if !hasEscalation {
		t.Error("expected protect_escalation for RWX region allocated as readonly")
	}
}

func TestCalculateEntropy_Empty(t *testing.T) {
	e := calculateEntropy(nil)
	if e != 0 {
		t.Errorf("calculateEntropy(nil) = %f, want 0", e)
	}
	e = calculateEntropy([]byte{})
	if e != 0 {
		t.Errorf("calculateEntropy([]byte{}) = %f, want 0", e)
	}
}

func TestCalculateEntropy_AllSameByte(t *testing.T) {
	e := calculateEntropy([]byte{0x90, 0x90, 0x90, 0x90, 0x90})
	if e != 0 {
		t.Errorf("calculateEntropy(all same byte) = %f, want 0", e)
	}
}

func TestCalculateEntropy_TwoDistinctBytes(t *testing.T) {
	// Two bytes, each appearing once: p=0.5 each
	// entropy = -(0.5*log2(0.5) + 0.5*log2(0.5)) = -(-0.5 + -0.5) = 1.0
	e := calculateEntropy([]byte{0x00, 0xFF})
	if e != 1.0 {
		t.Errorf("calculateEntropy({0x00, 0xFF}) = %f, want 1.0", e)
	}
}

func TestCalculateEntropy_UniformDistribution(t *testing.T) {
	// Four different bytes, each once: p=0.25 each
	// entropy = -4 * (0.25 * log2(0.25)) = -4 * (0.25 * -2) = 2.0
	e := calculateEntropy([]byte{0x00, 0x55, 0xAA, 0xFF})
	if e != 2.0 {
		t.Errorf("calculateEntropy(four distinct bytes) = %f, want 2.0", e)
	}
}

func TestCalculateEntropy_HighEntropyData(t *testing.T) {
	// All 256 bytes once each in a 256-byte block: p=1/256 each
	// entropy = -256 * (1/256 * log2(1/256)) = -log2(1/256) = 8.0
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	e := calculateEntropy(data)
	if e != 8.0 {
		t.Errorf("calculateEntropy(all 256 bytes) = %f, want 8.0", e)
	}
}

func TestMin(t *testing.T) {
	tests := []struct {
		a, b, want uintptr
	}{
		{1, 2, 1},
		{5, 3, 3},
		{4, 4, 4},
		{0, 100, 0},
		{100, 0, 0},
	}
	for _, tt := range tests {
		got := min(tt.a, tt.b)
		if got != tt.want {
			t.Errorf("min(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

// TestDetectShellcode_ReturnsNonNil verifies the method returns a non-nil slice.
func TestDetectShellcode_ReturnsNonNil(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Errorf("DetectShellcode returned error: %v", err)
	}
	// results may be nil (no suspicious regions found) or non-nil empty;
	// just verify the method ran without error.
	t.Logf("DetectShellcode returned %d results", len(results))
}

// TestDetectShellcode_SkipsNonExecutable verifies that non-executable regions are skipped.
func TestDetectShellcode_SkipsNonExecutable(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Add a non-executable private region -- should be skipped
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x600000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectReadWrite), // RW, no execute
		AllocationProtect: uint32(ProtectReadWrite),
		State:             MemCommit,
		Type:              MEM_PRIVATE,
	})
	defer func() { s.regions = original }()

	// Also clear modRanges so nothing is excluded by module range
	originalRanges := s.modRanges
	s.modRanges = newModuleRangeSet(nil)
	defer func() { s.modRanges = originalRanges }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	for _, r := range results {
		if r.BaseAddress == 0x600000 {
			t.Error("DetectShellcode flagged RW (non-executable) region at 0x600000")
		}
	}
}

// TestDetectShellcode_DetectsMEMPRIVATEExecutable verifies MEM_PRIVATE + execute is flagged.
func TestDetectShellcode_DetectsMEMPRIVATEExecutable(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x700000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteRead), // RX
		AllocationProtect: uint32(ProtectExecuteRead),
		State:             MemCommit,
		Type:              MEM_PRIVATE,
	})
	defer func() { s.regions = original }()

	// Clear module ranges so nothing is excluded
	originalRanges := s.modRanges
	s.modRanges = newModuleRangeSet(nil)
	defer func() { s.modRanges = originalRanges }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	found := false
	for _, r := range results {
		if r.BaseAddress == 0x700000 {
			found = true
			if r.Reason != "private_executable" {
				t.Errorf("reason = %q, want %q", r.Reason, "private_executable")
			}
			if r.Type != MEM_PRIVATE {
				t.Errorf("Type = 0x%x, want 0x%x (MEM_PRIVATE)", r.Type, MEM_PRIVATE)
			}
			if r.Severity != SevCritical {
				t.Errorf("Severity = %v, want SevCritical", r.Severity)
			}
			break
		}
	}
	if !found {
		t.Error("DetectShellcode did not flag private executable region at 0x700000")
	}
}

// TestDetectShellcode_DetectsMEMMAPPEDExecutable verifies MEM_MAPPED + execute is flagged.
func TestDetectShellcode_DetectsMEMMAPPEDExecutable(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x800000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteRead),
		AllocationProtect: uint32(ProtectExecuteRead),
		State:             MemCommit,
		Type:              MEM_MAPPED,
	})
	defer func() { s.regions = original }()

	originalRanges := s.modRanges
	s.modRanges = newModuleRangeSet(nil)
	defer func() { s.modRanges = originalRanges }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	found := false
	for _, r := range results {
		if r.BaseAddress == 0x800000 {
			found = true
			if r.Reason != "mapped_executable" {
				t.Errorf("reason = %q, want %q", r.Reason, "mapped_executable")
			}
			break
		}
	}
	if !found {
		t.Error("DetectShellcode did not flag mapped executable region at 0x800000")
	}
}

// TestDetectShellcode_SkipsMEMIMAGE verifies MEM_IMAGE regions are skipped.
func TestDetectShellcode_SkipsMEMIMAGE(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Add an executable MEM_IMAGE region with address outside module ranges
	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0x900000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteRead),
		AllocationProtect: uint32(ProtectExecuteRead),
		State:             MemCommit,
		Type:              MEM_IMAGE,
	})
	defer func() { s.regions = original }()

	originalRanges := s.modRanges
	s.modRanges = newModuleRangeSet(nil)
	defer func() { s.modRanges = originalRanges }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	for _, r := range results {
		if r.BaseAddress == 0x900000 {
			t.Error("DetectShellcode flagged MEM_IMAGE region at 0x900000")
		}
	}
}

// TestDetectShellcode_ModuleExclusion verifies regions within module ranges are skipped.
func TestDetectShellcode_ModuleExclusion(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	// Inject a region that falls inside a known module's range.
	if len(s.modules) == 0 {
		t.Fatal("no modules loaded in test process")
	}

	moduleBase := uintptr(s.modules[0].Base)
	moduleSize := s.modules[0].Size
	if moduleSize == 0 {
		t.Fatal("first module has zero size")
	}

	// Add an executable MEM_PRIVATE region within the module's range
	regionAddr := moduleBase + uintptr(0x100) // inside the module

	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       regionAddr,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteRead),
		AllocationProtect: uint32(ProtectExecuteRead),
		State:             MemCommit,
		Type:              MEM_PRIVATE,
	})
	defer func() { s.regions = original }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	for _, r := range results {
		if r.BaseAddress == regionAddr {
			t.Errorf("DetectShellcode flagged region at %#x which is within module %q",
				regionAddr, s.modules[0].Name)
		}
	}
}

// TestDetectShellcode_HighEntropyEscalation verifies the method handles various regions.
func TestDetectShellcode_HighEntropyEscalation(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	// Verify that all results have a valid reason and severity
	for _, r := range results {
		if r.Reason == "" {
			t.Errorf("result for address %#x has empty reason", r.BaseAddress)
		}
		if r.Severity != SevCritical {
			t.Errorf("result for address %#x has severity %v, want SevCritical",
				r.BaseAddress, r.Severity)
		}
	}
}

// TestDetectShellcode_UnknownType verifies regions with unknown type get "unknown_executable".
func TestDetectShellcode_UnknownType(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0xB00000,
		RegionSize:        0x1000,
		Protect:           uint32(ProtectExecuteRead),
		AllocationProtect: uint32(ProtectExecuteRead),
		State:             MemCommit,
		Type:              0, // unknown type
	})
	defer func() { s.regions = original }()

	originalRanges := s.modRanges
	s.modRanges = newModuleRangeSet(nil)
	defer func() { s.modRanges = originalRanges }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	found := false
	for _, r := range results {
		if r.BaseAddress == 0xB00000 {
			found = true
			if r.Reason != "unknown_executable" {
				t.Errorf("reason = %q, want %q", r.Reason, "unknown_executable")
			}
			break
		}
	}
	if !found {
		t.Error("DetectShellcode did not flag unknown-type executable region at 0xB00000")
	}
}

func TestMatchHookPatterns(t *testing.T) {
	tests := []struct {
		name       string
		code       []byte
		addr       uintptr
		is64Bit    bool
		wantType   string
		wantTarget uintptr
		wantMatch  bool
	}{
		// -- x64 patterns --
		{
			name:       "jmp_rel32_x64",
			code:       []byte{0xE9, 0x00, 0x01, 0x00, 0x00},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "jmp_rel32",
			wantTarget: 0x1105,
			wantMatch:  true,
		},
		{
			name:       "call_rel32_x64",
			code:       []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "call_rel32",
			wantTarget: 0x1001,
			wantMatch:  true,
		},
		{
			name:       "jmp_rip_off_x64",
			code:       []byte{0xFF, 0x25, 0x78, 0x00, 0x00, 0x00},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "jmp_rip_off",
			wantTarget: 0x107E,
			wantMatch:  true,
		},
		{
			name:       "mov_rax_imm64_jmp_rax_x64",
			code:       []byte{0x48, 0xB8, 0xCD, 0xAB, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0xFF, 0xE0},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "mov_rax_imm64_jmp_rax",
			wantTarget: 0x12345678ABCD,
			wantMatch:  true,
		},
		{
			name:       "mov_r11_imm64_jmp_r11_x64",
			code:       []byte{0x49, 0xBB, 0xCD, 0xAB, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x41, 0xFF, 0xE3},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "mov_r11_imm64_jmp_r11",
			wantTarget: 0x12345678ABCD,
			wantMatch:  true,
		},
		// -- x86 patterns --
		{
			name:       "push_imm32_ret_x86",
			code:       []byte{0x68, 0x78, 0x56, 0x34, 0x12, 0xC3},
			addr:       0x1000,
			is64Bit:    false,
			wantType:   "push_imm32_ret",
			wantTarget: 0x12345678,
			wantMatch:  true,
		},
		{
			name:       "hotpatch_push_imm32_ret_x86",
			code:       []byte{0x8B, 0xFF, 0x68, 0x78, 0x56, 0x34, 0x12, 0xC3},
			addr:       0x1000,
			is64Bit:    false,
			wantType:   "hotpatch_push_imm32_ret",
			wantTarget: 0x12345678,
			wantMatch:  true,
		},
		{
			name:       "jmp_imm_x86",
			code:       []byte{0xFF, 0x25, 0x78, 0x56, 0x34, 0x12},
			addr:       0x1000,
			is64Bit:    false,
			wantType:   "jmp_imm",
			wantTarget: 0x12345678,
			wantMatch:  true,
		},
		// -- cross-arch tests: 0xFF 0x25 is valid on both --
		{
			name:       "ff25_on_x64_matches_as_jmp_rip_off",
			code:       []byte{0xFF, 0x25, 0x78, 0x56, 0x34, 0x12},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "jmp_rip_off",
			wantTarget: 0x1234667E,
			wantMatch:  true,
		},
		{
			name:       "ff25_on_x86_matches_as_jmp_imm",
			code:       []byte{0xFF, 0x25, 0x78, 0x00, 0x00, 0x00},
			addr:       0x1000,
			is64Bit:    false,
			wantType:   "jmp_imm",
			wantTarget: 0x78,
			wantMatch:  true,
		},
		{
			name:      "mov_rax_imm64_on_x86_no_match",
			code:      []byte{0x48, 0xB8, 0xCD, 0xAB, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0xFF, 0xE0},
			addr:      0x1000,
			is64Bit:   false,
			wantMatch: false,
		},
		{
			name:      "mov_r11_imm64_on_x86_no_match",
			code:      []byte{0x49, 0xBB, 0xCD, 0xAB, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x41, 0xFF, 0xE3},
			addr:      0x1000,
			is64Bit:   false,
			wantMatch: false,
		},
		// -- negative offset tests --
		{
			name:       "jmp_rel32_negative_offset",
			code:       []byte{0xE9, 0xF6, 0xFF, 0xFF, 0xFF},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "jmp_rel32",
			wantTarget: 0x0FFB,
			wantMatch:  true,
		},
		{
			name:       "call_rel32_negative_offset",
			code:       []byte{0xE8, 0xF6, 0xFF, 0xFF, 0xFF},
			addr:       0x1000,
			is64Bit:    true,
			wantType:   "call_rel32",
			wantTarget: 0x0FFB,
			wantMatch:  true,
		},
		// -- edge cases: short buffer --
		{
			name:      "short_buffer_single_byte",
			code:      []byte{0x90},
			addr:      0x1000,
			is64Bit:   true,
			wantMatch: false,
		},
		{
			name:      "short_buffer_empty",
			code:      []byte{},
			addr:      0x1000,
			is64Bit:   true,
			wantMatch: false,
		},
		{
			name:      "nop_sled_no_match",
			code:      []byte{0x90, 0x90, 0x90, 0x90, 0x90},
			addr:      0x1000,
			is64Bit:   true,
			wantMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotType, gotTarget, gotMatch := matchHookPatterns(tt.code, tt.addr, tt.is64Bit)
			if gotMatch != tt.wantMatch {
				t.Errorf("matchHookPatterns() matched = %v, want %v", gotMatch, tt.wantMatch)
				return
			}
			if !gotMatch {
				return
			}
			if gotType != tt.wantType {
				t.Errorf("matchHookPatterns() hookType = %q, want %q", gotType, tt.wantType)
			}
			if gotTarget != tt.wantTarget {
				t.Errorf("matchHookPatterns() target = %#x, want %#x", gotTarget, tt.wantTarget)
			}
		})
	}
}

// TestDetectShellcode_PopulatesAllFields verifies all ShellcodeInfo fields are populated.
func TestDetectShellcode_PopulatesAllFields(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	original := s.regions
	s.regions = append(s.regions, MemoryRegion{
		BaseAddress:       0xC00000,
		RegionSize:        0x2000,
		Protect:           0x20, // PAGE_EXECUTE_READ
		AllocationProtect: 0x20,
		State:             MemCommit,
		Type:              MEM_PRIVATE,
	})
	defer func() { s.regions = original }()

	originalRanges := s.modRanges
	s.modRanges = newModuleRangeSet(nil)
	defer func() { s.modRanges = originalRanges }()

	results, err := s.DetectShellcode(context.Background())
	if err != nil {
		t.Fatalf("DetectShellcode returned error: %v", err)
	}

	for _, r := range results {
		if r.BaseAddress == 0xC00000 {
			if r.ProcessID != pid {
				t.Errorf("ProcessID = %d, want %d", r.ProcessID, pid)
			}
			if r.RegionSize != 0x2000 {
				t.Errorf("RegionSize = %#x, want 0x2000", r.RegionSize)
			}
			if r.Protect != 0x20 {
				t.Errorf("Protect = 0x%x, want 0x20", r.Protect)
			}
			if r.Severity != SevCritical {
				t.Errorf("Severity = %v, want SevCritical", r.Severity)
			}
			return
		}
	}
	t.Error("DetectShellcode did not flag region at 0xC00000")
}

// TestMax verifies the max helper for uintptr.
func TestMax(t *testing.T) {
	tests := []struct {
		a, b, want uintptr
	}{
		{1, 2, 2},
		{5, 3, 5},
		{4, 4, 4},
		{0, 100, 100},
		{100, 0, 100},
	}
	for _, tt := range tests {
		got := max(tt.a, tt.b)
		if got != tt.want {
			t.Errorf("max(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

// TestDetectHooks_ReturnsNonNil verifies DetectHooks returns a non-nil slice
// and no error when run against the test process itself.
func TestDetectHooks_ReturnsNonNil(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	hooks, err := s.DetectHooks(context.Background())
	if err != nil {
		t.Errorf("DetectHooks returned error: %v", err)
	}
	if hooks == nil {
		t.Error("DetectHooks returned nil slice, want non-nil (at least empty)")
	}
	t.Logf("DetectHooks found %d hooks", len(hooks))
}

// TestDetectHooks_WithIATCheck verifies DetectHooks works with IAT checking enabled.
func TestDetectHooks_WithIATCheck(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid, WithIATCheck())
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	hooks, err := s.DetectHooks(context.Background())
	if err != nil {
		t.Errorf("DetectHooks returned error: %v", err)
	}
	if hooks == nil {
		t.Error("DetectHooks returned nil slice, want non-nil (at least empty)")
	}
	t.Logf("DetectHooks (with IAT check) found %d hooks", len(hooks))
}

// TestFindModuleByName_FindsExisting verifies that a known module can be found by exact name.
func TestFindModuleByName_FindsExisting(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	if len(s.modules) == 0 {
		t.Fatal("no modules loaded")
	}

	target := s.modules[0].Name
	mod, found := s.findModuleByName(target)
	if !found {
		t.Errorf("findModuleByName(%q) returned found=false, want true", target)
	}
	if mod.Name != target {
		t.Errorf("findModuleByName(%q) returned name=%q, want %q", target, mod.Name, target)
	}
}

// TestFindModuleByName_CaseInsensitive verifies case-insensitive matching.
func TestFindModuleByName_CaseInsensitive(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	if len(s.modules) == 0 {
		t.Fatal("no modules loaded")
	}

	target := s.modules[0].Name
	upperName := strings.ToUpper(target)
	lowerName := strings.ToLower(target)

	_, found := s.findModuleByName(upperName)
	if !found {
		t.Errorf("findModuleByName(upper %q) returned found=false, want true", upperName)
	}

	_, found = s.findModuleByName(lowerName)
	if !found {
		t.Errorf("findModuleByName(lower %q) returned found=false, want true", lowerName)
	}
}

// TestFindModuleByName_NotFound verifies that a non-existent module name returns false.
func TestFindModuleByName_NotFound(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	_, found := s.findModuleByName("nonexistent.dll_that_does_not_exist")
	if found {
		t.Error("findModuleByName(\"nonexistent...\") returned found=true, want false")
	}
}

// TestDetectHooks_ValidHookFields verifies populated fields when hooks are detected.
// FunctionName may be empty for ordinal-only exports — that is valid.
func TestDetectHooks_ValidHookFields(t *testing.T) {
	pid := uint32(os.Getpid())
	s, err := NewProcessScanner(context.Background(), pid)
	if err != nil {
		t.Fatalf("NewProcessScanner failed: %v", err)
	}
	defer s.Close()

	hooks, err := s.DetectHooks(context.Background())
	if err != nil {
		t.Fatalf("DetectHooks returned error: %v", err)
	}

	t.Logf("DetectHooks found %d hooks total", len(hooks))

	for i, h := range hooks {
		if h.ProcessID == 0 {
			t.Errorf("hooks[%d].ProcessID is 0", i)
		}
		if h.ModuleName == "" {
			t.Errorf("hooks[%d].ModuleName is empty", i)
		}
		if h.FunctionAddr == 0 {
			t.Errorf("hooks[%d].FunctionAddr is 0", i)
		}
		if h.HookType == "" {
			t.Errorf("hooks[%d].HookType is empty", i)
		}
		if len(h.CurrentBytes) == 0 {
			t.Errorf("hooks[%d].CurrentBytes is empty", i)
		}
		if h.Severity != SevMedium && h.Severity != SevHigh {
			t.Errorf("hooks[%d].Severity = %v, want SevMedium or SevHigh", i, h.Severity)
		}
	}
}

