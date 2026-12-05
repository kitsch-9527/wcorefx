//go:build windows

package pefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// requireWindows skips the test if the current operating system is not
// Windows.
func requireWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the test needs Windows")
	}
}

// Addresses in the image that buildImage lays out.
const (
	imageFileOffset = 0x80
	optionalSize    = 240
	sectionTable    = imageFileOffset + 4 + 20 + optionalSize // 0x188
	textOffset      = 0x200
	textRVA         = 0x1000
	textSize        = 0x200

	exportRVA     = textRVA + 0x00
	exportFuncs   = textRVA + 0x40
	exportNames   = textRVA + 0x48
	exportOrds    = textRVA + 0x50
	exportDLLName = textRVA + 0x60
	importRVA     = textRVA + 0x80
	importINT     = textRVA + 0xC0
	importIAT     = textRVA + 0xD0
	importName    = textRVA + 0xE0
	importDLLName = textRVA + 0x100
	exportedName  = textRVA + 0x120
	exportedCode  = textRVA + 0x130
)

// buildImage returns a PE32+ image with one section, one exported function
// and one imported function. Each test copies the image before it changes
// it.
func buildImage() []byte {
	image := make([]byte, textOffset+textSize)
	at := func(rva uint32) []byte {
		return image[textOffset+int(rva-textRVA):]
	}
	put := func(rva uint32, s string) {
		copy(at(rva), s)
	}

	// The DOS header and the signature of the image.
	copy(image, "MZ")
	binary.LittleEndian.PutUint32(image[0x3c:], imageFileOffset)
	copy(image[imageFileOffset:], "PE\x00\x00")

	coff := image[imageFileOffset+4:]
	binary.LittleEndian.PutUint16(coff[0:], 0x8664) // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(coff[2:], 1)      // one section
	binary.LittleEndian.PutUint16(coff[16:], optionalSize)
	binary.LittleEndian.PutUint16(coff[18:], 0x0022) // executable, large address aware

	optional := image[imageFileOffset+4+20:]
	binary.LittleEndian.PutUint16(optional[0:], 0x20b) // PE32+
	binary.LittleEndian.PutUint32(optional[108:], 16)  // NumberOfRvaAndSizes
	binary.LittleEndian.PutUint32(optional[112:], exportRVA)
	binary.LittleEndian.PutUint32(optional[116:], 40)
	binary.LittleEndian.PutUint32(optional[120:], importRVA)
	binary.LittleEndian.PutUint32(optional[124:], 20)

	section := image[sectionTable:]
	copy(section, ".text")
	binary.LittleEndian.PutUint32(section[8:], textSize)    // VirtualSize
	binary.LittleEndian.PutUint32(section[12:], textRVA)    // VirtualAddress
	binary.LittleEndian.PutUint32(section[16:], textSize)   // SizeOfRawData
	binary.LittleEndian.PutUint32(section[20:], textOffset) // PointerToRawData
	binary.LittleEndian.PutUint32(section[36:], 0x60000020) // code, readable, executable

	// The export directory.
	directory := at(exportRVA)
	binary.LittleEndian.PutUint32(directory[12:], exportDLLName) // Name
	binary.LittleEndian.PutUint32(directory[16:], 1)             // Base
	binary.LittleEndian.PutUint32(directory[20:], 1)             // NumberOfFunctions
	binary.LittleEndian.PutUint32(directory[24:], 1)             // NumberOfNames
	binary.LittleEndian.PutUint32(directory[28:], exportFuncs)   // AddressOfFunctions
	binary.LittleEndian.PutUint32(directory[32:], exportNames)   // AddressOfNames
	binary.LittleEndian.PutUint32(directory[36:], exportOrds)    // AddressOfNameOrdinals
	binary.LittleEndian.PutUint32(at(exportFuncs), exportedCode)
	binary.LittleEndian.PutUint32(at(exportNames), exportedName)
	binary.LittleEndian.PutUint16(at(exportOrds), 0)
	put(exportDLLName, "test.dll")
	put(exportedName, "Exported")

	// The import directory: one library, one function that comes by name.
	descriptor := at(importRVA)
	binary.LittleEndian.PutUint32(descriptor[0:], importINT)      // OriginalFirstThunk
	binary.LittleEndian.PutUint32(descriptor[12:], importDLLName) // Name
	binary.LittleEndian.PutUint32(descriptor[16:], importIAT)     // FirstThunk
	binary.LittleEndian.PutUint64(at(importINT), importName)
	binary.LittleEndian.PutUint64(at(importINT+8), 0)
	put(importName+2, "CreateFileW")
	put(importDLLName, "kernel32.dll")

	return image
}

func TestNew(t *testing.T) {
	file, err := New(bytes.NewReader(buildImage()))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	if !file.Is64() {
		t.Error("Is64() = false, want a PE32+ image")
	}
	sections := file.Sections()
	if len(sections) != 1 || sections[0].Name != ".text" {
		t.Fatalf("Sections() = %+v, want the one .text section", sections)
	}
	if address, size := file.DataDirectory(0); address != exportRVA || size != 40 {
		t.Errorf("DataDirectory(0) = %#x, %d; want %#x, 40", address, size, exportRVA)
	}
	if address, size := file.DataDirectory(15); address != 0 || size != 0 {
		t.Errorf("DataDirectory(15) = %#x, %d; want zero", address, size)
	}

	tests := []struct {
		name   string
		rva    uint32
		want   uint32
		wantOK bool
	}{
		{"the start of the section", textRVA, textOffset, true},
		{"an address in the section", exportFuncs, textOffset + exportFuncs - textRVA, true},
		{"the last byte of the section", textRVA + textSize - 1, textOffset + textSize - 1, true},
		{"an address before the section", 0, 0, false},
		{"an address behind the section", textRVA + textSize, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offset, err := file.RVAtoOffset(tt.rva)
			if (err == nil) != tt.wantOK {
				t.Fatalf("RVAtoOffset(%#x) returned %#x, %v; want success %v", tt.rva, offset, err, tt.wantOK)
			}
			if tt.wantOK && offset != tt.want {
				t.Errorf("RVAtoOffset(%#x) = %#x, want %#x", tt.rva, offset, tt.want)
			}
			if !tt.wantOK && !errors.Is(err, ErrRVA) {
				t.Errorf("RVAtoOffset(%#x) failed with %v, want an error that matches ErrRVA", tt.rva, err)
			}
		})
	}
}

func TestExports(t *testing.T) {
	file, err := New(bytes.NewReader(buildImage()))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	exports, err := file.Exports()
	if err != nil {
		t.Fatalf("Exports() failed: %v", err)
	}
	if exports.DllName != "test.dll" {
		t.Errorf("DllName = %q, want %q", exports.DllName, "test.dll")
	}
	if exports.Base != 1 {
		t.Errorf("Base = %d, want 1", exports.Base)
	}
	want := ExportedFunction{Name: "Exported", Ordinal: 1, Address: exportedCode}
	if len(exports.Functions) != 1 || exports.Functions[0] != want {
		t.Errorf("Functions = %+v, want %+v", exports.Functions, []ExportedFunction{want})
	}

	// An image without an export directory exports nothing, and that is
	// not an error.
	image := buildImage()
	binary.LittleEndian.PutUint32(image[imageFileOffset+4+20+112:], 0)
	binary.LittleEndian.PutUint32(image[imageFileOffset+4+20+116:], 0)
	plain, err := New(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}
	if exports, err := plain.Exports(); err != nil || exports != nil {
		t.Errorf("Exports() of an image without exports = %v, %v; want nil, <nil>", exports, err)
	}
}

func TestImports(t *testing.T) {
	file, err := New(bytes.NewReader(buildImage()))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	imports, err := file.Imports()
	if err != nil {
		t.Fatalf("Imports() failed: %v", err)
	}
	want := ImportDescriptor{DllName: "kernel32.dll", Functions: []ImportedFunction{{Name: "CreateFileW"}}}
	if len(imports) != 1 || imports[0].DllName != want.DllName ||
		len(imports[0].Functions) != 1 || imports[0].Functions[0] != want.Functions[0] {
		t.Errorf("Imports() = %+v, want %+v", imports, []ImportDescriptor{want})
	}
}

func TestMalformed(t *testing.T) {
	tests := []struct {
		name   string
		change func([]byte)
		check  func(*testing.T, *File)
		want   string
	}{
		{
			name:   "a count of functions that no program has",
			change: func(image []byte) { binary.LittleEndian.PutUint32(image[textOffset+20:], 0x10000000) },
			check:  func(t *testing.T, f *File) { _, err := f.Exports(); wantError(t, err, "more than") },
		},
		{
			name:   "more names than functions",
			change: func(image []byte) { binary.LittleEndian.PutUint32(image[textOffset+24:], 4) },
			check:  func(t *testing.T, f *File) { _, err := f.Exports(); wantError(t, err, "more names") },
		},
		{
			name:   "a name in the export directory",
			change: func(image []byte) { binary.LittleEndian.PutUint32(image[textOffset+28:], textRVA+0x1000) },
			check: func(t *testing.T, f *File) {
				_, err := f.Exports()
				if !errors.Is(err, ErrRVA) {
					t.Errorf("Exports() failed with %v, want an error that matches ErrRVA", err)
				}
			},
		},
		{
			name:   "an import table beyond the image",
			change: func(image []byte) { binary.LittleEndian.PutUint32(image[imageFileOffset+4+20+120:], 0x7fff0000) },
			check: func(t *testing.T, f *File) {
				_, err := f.Imports()
				if !errors.Is(err, ErrRVA) {
					t.Errorf("Imports() failed with %v, want an error that matches ErrRVA", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			image := buildImage()
			tt.change(image)
			file, err := New(bytes.NewReader(image))
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			tt.check(t, file)
		})
	}

	t.Run("a file that ends in the middle of the headers", func(t *testing.T) {
		if _, err := New(bytes.NewReader(buildImage()[:0x150])); err == nil {
			t.Error("New() of a truncated image returned no error")
		}
	})
	t.Run("a file that is not a PE file", func(t *testing.T) {
		if _, err := New(bytes.NewReader([]byte("not a program"))); err == nil {
			t.Error("New() of a text file returned no error")
		}
	})
}

// wantError reports an error that mentions want.
func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("the call returned %v, want an error that says %q", err, want)
	}
}

func FuzzNew(f *testing.F) {
	f.Add(buildImage())
	f.Add([]byte("MZ"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := New(bytes.NewReader(data))
		if err != nil {
			return
		}
		// A file that parses must answer without reading beyond it.
		file.Is64()
		file.Sections()
		for i := 0; i < 16; i++ {
			file.DataDirectory(i)
			file.RVAtoOffset(uint32(i) * 0x1000)
		}
		_, _ = file.Exports()
		_, _ = file.Imports()
	})
}
