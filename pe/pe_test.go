package pe

import (
	"runtime"
	"testing"
)

// requireWindows skips the test if the current OS is not Windows.
func requireWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Skipping test: requires Windows")
	}
}

func TestOpenKernel32_DosHeader(t *testing.T) {
	requireWindows(t)
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	if pe == nil {
		t.Fatal("Open() returned nil PEFile")
	}
	if pe.DosHeader.EMagic != 0x5A4D {
		t.Fatalf("DOS magic = 0x%04X, want 0x5A4D (MZ)", pe.DosHeader.EMagic)
	}
}

func TestOpenKernel32_NtHeaders(t *testing.T) {
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	// Validate PE signature at e_lfanew
	if pe.FileHeader.Machine == 0 {
		t.Fatal("FileHeader.Machine is zero, NT headers not parsed")
	}
	if pe.FileHeader.NumberOfSections == 0 {
		t.Fatal("FileHeader.NumberOfSections is zero, expected at least 1 section")
	}
}

func TestOpenKernel32_Sections(t *testing.T) {
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	if len(pe.Sections) == 0 {
		t.Fatal("Sections slice is empty, expected at least 1 section")
	}
	if len(pe.Sections) != int(pe.FileHeader.NumberOfSections) {
		t.Fatalf("len(Sections)=%d, want %d", len(pe.Sections), pe.FileHeader.NumberOfSections)
	}
}

func TestOpenKernel32_OptionalHeader(t *testing.T) {
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	// kernel32.dll on 64-bit Windows is PE32+
	if !pe.Is64 {
		t.Fatal("kernel32.dll should be PE32+ (64-bit)")
	}
	if pe.OptionalHeader64 == nil {
		t.Fatal("OptionalHeader64 is nil, expected PE32+ optional header")
	}
	if pe.OptionalHeader64.Magic != 0x20B {
		t.Fatalf("OptionalHeader64.Magic = 0x%04X, want 0x20B", pe.OptionalHeader64.Magic)
	}
	if pe.OptionalHeader64.Subsystem == 0 {
		t.Fatal("OptionalHeader64.Subsystem is zero")
	}
}

func TestOpenKernel32_RVAtoOffset(t *testing.T) {
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	// Convert entry point RVA to file offset
	epRVA := pe.OptionalHeader64.AddressOfEntryPoint
	offset, err := pe.RVAtoOffset(epRVA)
	if err != nil {
		t.Fatalf("RVAtoOffset(0x%X) failed: %v", epRVA, err)
	}
	if offset == 0 {
		t.Fatal("RVAtoOffset returned 0, expected non-zero file offset")
	}
}

func TestOpenKernel32_Imports(t *testing.T) {
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	imports, err := pe.Imports()
	if err != nil {
		t.Fatalf("Imports() failed: %v", err)
	}

	// kernel32.dll is a core DLL that imports from at least ntdll.dll
	if len(imports) == 0 {
		t.Fatal("Expected at least 1 import descriptor, got 0")
	}

	found := false
	for _, imp := range imports {
		if imp.DllName != "" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("No import descriptors with a DLL name found")
	}

	// Check that each descriptor has functions
	for _, imp := range imports {
		if imp.DllName != "" && len(imp.Functions) == 0 {
			t.Fatalf("Import from %q has no functions", imp.DllName)
		}
	}
}

// PE32 (32-bit) tests — use SysWOW64 which contains 32-bit binaries on 64-bit Windows

func TestOpenSysWOW64_PE32_OptionalHeader(t *testing.T) {
	requireWindows(t)
	pe, err := Open("C:\\Windows\\SysWOW64\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	if pe.Is64 {
		t.Fatal("SysWOW64 kernel32.dll should be PE32 (32-bit)")
	}
	if pe.OptionalHeader32 == nil {
		t.Fatal("OptionalHeader32 is nil, expected PE32 optional header")
	}
	if pe.OptionalHeader32.Magic != 0x10B {
		t.Fatalf("OptionalHeader32.Magic = 0x%04X, want 0x10B", pe.OptionalHeader32.Magic)
	}
	if pe.OptionalHeader32.Subsystem == 0 {
		t.Fatal("OptionalHeader32.Subsystem is zero")
	}
	if pe.OptionalHeader32.AddressOfEntryPoint == 0 {
		t.Fatal("OptionalHeader32.AddressOfEntryPoint is zero")
	}
}

func TestOpenSysWOW64_PE32_Exports(t *testing.T) {
	requireWindows(t)
	pe, err := Open("C:\\Windows\\SysWOW64\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	ed, err := pe.Exports()
	if err != nil {
		t.Fatalf("Exports() failed: %v", err)
	}
	if ed == nil {
		t.Fatal("Exports() returned nil")
	}
	if ed.DllName != "KERNEL32.dll" {
		t.Fatalf("DllName = %q, want KERNEL32.dll", ed.DllName)
	}
	if len(ed.Functions) == 0 {
		t.Fatal("Exported functions slice is empty, expected at least 1 export")
	}
}

func TestOpenSysWOW64_PE32_Imports(t *testing.T) {
	requireWindows(t)
	pe, err := Open("C:\\Windows\\SysWOW64\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	imports, err := pe.Imports()
	if err != nil {
		t.Fatalf("Imports() failed: %v", err)
	}

	if len(imports) == 0 {
		t.Fatal("Expected at least 1 import descriptor, got 0")
	}

	found := false
	for _, imp := range imports {
		if imp.DllName != "" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("No import descriptors with a DLL name found")
	}

	for _, imp := range imports {
		if imp.DllName != "" && len(imp.Functions) == 0 {
			t.Fatalf("Import from %q has no functions", imp.DllName)
		}
	}
}

func TestOpenKernel32_Exports(t *testing.T) {
	pe, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	ed, err := pe.Exports()
	if err != nil {
		t.Fatalf("Exports() failed: %v", err)
	}
	if ed == nil {
		t.Fatal("Exports() returned nil")
	}
	if ed.DllName != "KERNEL32.dll" {
		t.Fatalf("DllName = %q, want KERNEL32.dll", ed.DllName)
	}
	if len(ed.Functions) == 0 {
		t.Fatal("Exported functions slice is empty, expected at least 1 export")
	}
}
