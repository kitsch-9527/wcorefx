// Package pefile provides PE (Portable Executable) file format parsing.
package pefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
)

// ImageDosHeader represents the IMAGE_DOS_HEADER structure (first 64 bytes).
type ImageDosHeader struct {
	EMagic  uint16 // "MZ" = 0x5A4D
	_       [58]byte
	ELfanew int32 // file offset to PE signature
}

// PEFile represents a parsed PE file.
type File struct {
	DosHeader        ImageDosHeader
	FileHeader       ImageFileHeader
	Is64             bool
	OptionalHeader64 *ImageOptionalHeader64
	OptionalHeader32 *ImageOptionalHeader32
	Sections         []ImageSectionHeader
	reader           io.ReadSeeker
}

// Open opens and parses a PE file from the given path.
func Open(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return OpenReader(bytes.NewReader(data))
}

// OpenReader parses a PE file from the given io.ReadSeeker.
func OpenReader(r io.ReadSeeker) (*File, error) {
	f := &File{reader: r}

	// Read DOS header
	if err := binary.Read(r, binary.LittleEndian, &f.DosHeader); err != nil {
		return nil, err
	}

	// Validate MZ signature
	if f.DosHeader.EMagic != 0x5A4D {
		return nil, errors.New("pefile: invalid DOS signature")
	}

	// Seek to PE signature location
	if _, err := r.Seek(int64(f.DosHeader.ELfanew), io.SeekStart); err != nil {
		return nil, err
	}

	// Read and validate PE signature (4 bytes: "PE\0\0")
	var peSig uint32
	if err := binary.Read(r, binary.LittleEndian, &peSig); err != nil {
		return nil, err
	}
	if peSig != 0x00004550 {
		return nil, errors.New("pefile: invalid PE signature")
	}

	// Read IMAGE_FILE_HEADER
	if err := binary.Read(r, binary.LittleEndian, &f.FileHeader); err != nil {
		return nil, err
	}

	// Parse optional header
	optHeaderStart, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}

	var magic uint16
	if err := binary.Read(r, binary.LittleEndian, &magic); err != nil {
		return nil, err
	}

	// Seek back to the start of the optional header
	if _, err := r.Seek(optHeaderStart, io.SeekStart); err != nil {
		return nil, err
	}

	if magic == 0x20B {
		// PE32+
		f.Is64 = true
		f.OptionalHeader64 = new(ImageOptionalHeader64)
		if err := binary.Read(r, binary.LittleEndian, f.OptionalHeader64); err != nil {
			return nil, err
		}
	} else {
		// PE32
		f.Is64 = false
		f.OptionalHeader32 = new(ImageOptionalHeader32)
		if err := binary.Read(r, binary.LittleEndian, f.OptionalHeader32); err != nil {
			return nil, err
		}
	}

	// Move to section headers (safe position after optional header)
	secOffset := optHeaderStart + int64(f.FileHeader.SizeOfOptionalHeader)
	if _, err := r.Seek(secOffset, io.SeekStart); err != nil {
		return nil, err
	}

	// Read section headers
	numSections := int(f.FileHeader.NumberOfSections)
	f.Sections = make([]ImageSectionHeader, numSections)
	if err := binary.Read(r, binary.LittleEndian, &f.Sections); err != nil {
		return nil, err
	}

	return f, nil
}

// RVAtoOffset converts a Relative Virtual Address (RVA) to a file offset
// by looking up the containing section.
func (f *File) RVAtoOffset(rva uint32) (uint32, error) {
	for _, sec := range f.Sections {
		vaStart := sec.VirtualAddress
		vaEnd := vaStart + max(sec.VirtualSize, sec.SizeOfRawData)
		if rva >= vaStart && rva < vaEnd {
			return sec.PointerToRawData + (rva - vaStart), nil
		}
	}
	return 0, errors.New("pefile: RVA not found in any section")
}

// max returns the larger of two uint32 values.
func max(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}
