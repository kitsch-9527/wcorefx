package pefile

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
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	if f == nil {
		t.Fatal("Open() returned nil PEFile")
	}
	if f.DosHeader.EMagic != 0x5A4D {
		t.Fatalf("DOS magic = 0x%04X, want 0x5A4D (MZ)", f.DosHeader.EMagic)
	}
}

func TestOpenKernel32_NtHeaders(t *testing.T) {
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	// Validate PE signature at e_lfanew
	if f.FileHeader.Machine == 0 {
		t.Fatal("FileHeader.Machine is zero, NT headers not parsed")
	}
	if f.FileHeader.NumberOfSections == 0 {
		t.Fatal("FileHeader.NumberOfSections is zero, expected at least 1 section")
	}
}

func TestOpenKernel32_Sections(t *testing.T) {
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	if len(f.Sections) == 0 {
		t.Fatal("Sections slice is empty, expected at least 1 section")
	}
	if len(f.Sections) != int(f.FileHeader.NumberOfSections) {
		t.Fatalf("len(Sections)=%d, want %d", len(f.Sections), f.FileHeader.NumberOfSections)
	}
}

func TestOpenKernel32_OptionalHeader(t *testing.T) {
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	// A 32-bit test process opens the 32-bit kernel32 of SysWOW64, and a
	// 64-bit one the 64-bit image of System32.
	if f.Is64 {
		if f.OptionalHeader64 == nil {
			t.Fatal("OptionalHeader64 is nil, expected a PE32+ optional header")
		}
		if f.OptionalHeader64.Magic != 0x20B {
			t.Fatalf("OptionalHeader64.Magic = 0x%04X, want 0x20B", f.OptionalHeader64.Magic)
		}
		if f.OptionalHeader64.Subsystem == 0 {
			t.Fatal("OptionalHeader64.Subsystem is zero")
		}
		return
	}
	if f.OptionalHeader32 == nil {
		t.Fatal("OptionalHeader32 is nil, expected a PE32 optional header")
	}
	if f.OptionalHeader32.Magic != 0x10B {
		t.Fatalf("OptionalHeader32.Magic = 0x%04X, want 0x10B", f.OptionalHeader32.Magic)
	}
	if f.OptionalHeader32.Subsystem == 0 {
		t.Fatal("OptionalHeader32.Subsystem is zero")
	}
}

func TestOpenKernel32_RVAtoOffset(t *testing.T) {
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	// Convert entry point RVA to file offset
	var epRVA uint32
	if f.Is64 {
		epRVA = f.OptionalHeader64.AddressOfEntryPoint
	} else {
		epRVA = f.OptionalHeader32.AddressOfEntryPoint
	}
	offset, err := f.RVAtoOffset(epRVA)
	if err != nil {
		t.Fatalf("RVAtoOffset(0x%X) failed: %v", epRVA, err)
	}
	if offset == 0 {
		t.Fatal("RVAtoOffset returned 0, expected non-zero file offset")
	}
}

func TestOpenKernel32_Imports(t *testing.T) {
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	imports, err := f.Imports()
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
	f, err := Open("C:\\Windows\\SysWOW64\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	if f.Is64 {
		t.Fatal("SysWOW64 kernel32.dll should be PE32 (32-bit)")
	}
	if f.OptionalHeader32 == nil {
		t.Fatal("OptionalHeader32 is nil, expected PE32 optional header")
	}
	if f.OptionalHeader32.Magic != 0x10B {
		t.Fatalf("OptionalHeader32.Magic = 0x%04X, want 0x10B", f.OptionalHeader32.Magic)
	}
	if f.OptionalHeader32.Subsystem == 0 {
		t.Fatal("OptionalHeader32.Subsystem is zero")
	}
	if f.OptionalHeader32.AddressOfEntryPoint == 0 {
		t.Fatal("OptionalHeader32.AddressOfEntryPoint is zero")
	}
}

func TestOpenSysWOW64_PE32_Exports(t *testing.T) {
	requireWindows(t)
	f, err := Open("C:\\Windows\\SysWOW64\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	ed, err := f.Exports()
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
	f, err := Open("C:\\Windows\\SysWOW64\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	imports, err := f.Imports()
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
	f, err := Open("C:\\Windows\\System32\\kernel32.dll")
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	ed, err := f.Exports()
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
