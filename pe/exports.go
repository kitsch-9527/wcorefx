package pe

import (
	"encoding/binary"
	"errors"
	"io"
)

// ExportDirectory contains the parsed export table of a PE file.
type ExportDirectory struct {
	DllName   string
	Base      uint32
	Functions []ExportedFunction
}

// ExportedFunction represents a single exported function.
type ExportedFunction struct {
	Name    string
	Ordinal uint32
	Address uint32
}

// ImageExportDirectoryRaw represents the raw IMAGE_EXPORT_DIRECTORY structure (40 bytes).
type ImageExportDirectoryRaw struct {
	Characteristics       uint32
	TimeDateStamp         uint32
	MajorVersion          uint16
	MinorVersion          uint16
	Name                  uint32 // RVA to DLL name
	Base                  uint32
	NumberOfFunctions     uint32
	NumberOfNames         uint32
	AddressOfFunctions    uint32 // RVA to array of function RVAs
	AddressOfNames        uint32 // RVA to array of name RVAs
	AddressOfNameOrdinals uint32 // RVA to array of word ordinals
}

// Exports parses the export directory table and returns the export directory.
// Returns nil if the PE file has no export directory.
func (pe *PEFile) Exports() (*ExportDirectory, error) {
	// Check optional header availability
	if pe.OptionalHeader64 == nil && pe.OptionalHeader32 == nil {
		return nil, errors.New("pe: optional header not available")
	}

	// Export directory is at index 0
	var exportDir ImageDataDirectory
	if pe.OptionalHeader64 != nil {
		exportDir = pe.OptionalHeader64.DataDirectory[0]
	} else {
		exportDir = pe.OptionalHeader32.DataDirectory[0]
	}
	if exportDir.VirtualAddress == 0 && exportDir.Size == 0 {
		return nil, nil // No exports
	}

	// Find the export table offset in the file
	offset, err := pe.RVAtoOffset(exportDir.VirtualAddress)
	if err != nil {
		return nil, err
	}

	// Seek to the export directory
	if _, err := pe.reader.Seek(int64(offset), io.SeekStart); err != nil {
		return nil, err
	}

	var raw ImageExportDirectoryRaw
	if err := binary.Read(pe.reader, binary.LittleEndian, &raw); err != nil {
		return nil, err
	}

	// Read DLL name
	dllName, err := pe.readStringAtRVA(raw.Name)
	if err != nil {
		dllName = ""
	}

	ed := &ExportDirectory{
		DllName:   dllName,
		Base:      raw.Base,
		Functions: make([]ExportedFunction, 0, raw.NumberOfFunctions),
	}

	// Read function address array (RVAs)
	funcAddrOff, err := pe.RVAtoOffset(raw.AddressOfFunctions)
	if err != nil {
		return nil, err
	}

	funcAddrs := make([]uint32, raw.NumberOfFunctions)
	if _, err := pe.reader.Seek(int64(funcAddrOff), io.SeekStart); err != nil {
		return nil, err
	}
	if err := binary.Read(pe.reader, binary.LittleEndian, &funcAddrs); err != nil {
		return nil, err
	}

	// Read name pointer array (RVAs)
	nameAddrOff, err := pe.RVAtoOffset(raw.AddressOfNames)
	if err != nil {
		return nil, err
	}

	nameAddrs := make([]uint32, raw.NumberOfNames)
	if _, err := pe.reader.Seek(int64(nameAddrOff), io.SeekStart); err != nil {
		return nil, err
	}
	if err := binary.Read(pe.reader, binary.LittleEndian, &nameAddrs); err != nil {
		return nil, err
	}

	// Read ordinal array (words)
	ordOff, err := pe.RVAtoOffset(raw.AddressOfNameOrdinals)
	if err != nil {
		return nil, err
	}

	ordinals := make([]uint16, raw.NumberOfNames)
	if _, err := pe.reader.Seek(int64(ordOff), io.SeekStart); err != nil {
		return nil, err
	}
	if err := binary.Read(pe.reader, binary.LittleEndian, &ordinals); err != nil {
		return nil, err
	}

	// Build ordinal-to-name mapping
	nameByOrd := make(map[uint16]string)
	for i := uint32(0); i < raw.NumberOfNames; i++ {
		name, err := pe.readStringAtRVA(nameAddrs[i])
		if err == nil {
			nameByOrd[ordinals[i]] = name
		}
	}

	// Build exported functions list
	for i := uint32(0); i < raw.NumberOfFunctions; i++ {
		addr := funcAddrs[i]
		ordinal := raw.Base + i
		ef := ExportedFunction{
			Ordinal: ordinal,
			Address: addr,
		}
		if name, ok := nameByOrd[uint16(i)]; ok {
			ef.Name = name
		}
		ed.Functions = append(ed.Functions, ef)
	}

	return ed, nil
}

// readStringAtRVA reads a null-terminated string at the given RVA.
func (pe *PEFile) readStringAtRVA(rva uint32) (string, error) {
	offset, err := pe.RVAtoOffset(rva)
	if err != nil {
		return "", err
	}
	if _, err := pe.reader.Seek(int64(offset), io.SeekStart); err != nil {
		return "", err
	}

	var buf []byte
	tmp := make([]byte, 1)
	for {
		if _, err := pe.reader.Read(tmp); err != nil {
			return "", err
		}
		if tmp[0] == 0 {
			break
		}
		buf = append(buf, tmp[0])
	}
	return string(buf), nil
}

