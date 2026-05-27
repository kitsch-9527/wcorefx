package pe

import (
	"encoding/binary"
	"io"
)

// ImportDescriptor represents a single imported DLL.
type ImportDescriptor struct {
	DllName   string
	Functions []ImportedFunction
}

// ImportedFunction represents a single imported function.
type ImportedFunction struct {
	Name    string
	Ordinal uint16
}

// ImageImportDescriptorRaw represents the raw IMAGE_IMPORT_DESCRIPTOR structure (20 bytes).
type ImageImportDescriptorRaw struct {
	OriginalFirstThunk uint32 // RVA to INT
	TimeDateStamp      uint32
	ForwarderChain     uint32
	Name               uint32 // RVA to DLL name
	FirstThunk         uint32 // RVA to IAT
}

// Imports parses the import directory table and returns the list of imported DLLs.
func (pe *PEFile) Imports() ([]ImportDescriptor, error) {
	if pe.OptionalHeader64 == nil && pe.OptionalHeader32 == nil {
		return nil, nil
	}

	// Import directory is at index 1
	var importDir ImageDataDirectory
	if pe.OptionalHeader64 != nil {
		importDir = pe.OptionalHeader64.DataDirectory[1]
	} else {
		importDir = pe.OptionalHeader32.DataDirectory[1]
	}
	if importDir.VirtualAddress == 0 && importDir.Size == 0 {
		return nil, nil // No imports
	}

	// Find the import table offset in the file
	offset, err := pe.RVAtoOffset(importDir.VirtualAddress)
	if err != nil {
		return nil, err
	}

	// Read import descriptors until we hit an all-zeros entry
	var descriptors []ImageImportDescriptorRaw
	pos := int64(offset)
	for {
		if _, err := pe.reader.Seek(pos, io.SeekStart); err != nil {
			return nil, err
		}
		var desc ImageImportDescriptorRaw
		if err := binary.Read(pe.reader, binary.LittleEndian, &desc); err != nil {
			return nil, err
		}
		// Check for terminal entry (all fields zero)
		if desc.OriginalFirstThunk == 0 && desc.TimeDateStamp == 0 &&
			desc.ForwarderChain == 0 && desc.Name == 0 && desc.FirstThunk == 0 {
			break
		}
		descriptors = append(descriptors, desc)
		pos += 20 // Size of IMAGE_IMPORT_DESCRIPTOR
	}

	result := make([]ImportDescriptor, 0, len(descriptors))
	for _, desc := range descriptors {
		dllName, err := pe.readStringAtRVA(desc.Name)
		if err != nil {
			continue
		}

		// Use INT (OriginalFirstThunk) if available, otherwise fall back to IAT (FirstThunk)
		thunkRVA := desc.OriginalFirstThunk
		if thunkRVA == 0 {
			thunkRVA = desc.FirstThunk
		}
		if thunkRVA == 0 {
			continue
		}

		functions, err := pe.parseThunkArray(thunkRVA)
		if err != nil {
			continue
		}

		result = append(result, ImportDescriptor{
			DllName:   dllName,
			Functions: functions,
		})
	}

	return result, nil
}

// parseThunkArray reads the thunk (INT/IAT) array at the given RVA and returns
// the list of imported functions.
func (pe *PEFile) parseThunkArray(thunkRVA uint32) ([]ImportedFunction, error) {
	offset, err := pe.RVAtoOffset(thunkRVA)
	if err != nil {
		return nil, err
	}

	var functions []ImportedFunction

	if pe.Is64 {
		// PE32+: each thunk entry is 64 bits (ULONGLONG)
		thunkSize := 8
		ordinalMask := uint64(1 << 63)

		pos := int64(offset)
		for {
			if _, err := pe.reader.Seek(pos, io.SeekStart); err != nil {
				return nil, err
			}
			var thunk uint64
			if err := binary.Read(pe.reader, binary.LittleEndian, &thunk); err != nil {
				return nil, err
			}
			if thunk == 0 {
				break // End of array
			}

			if thunk&ordinalMask != 0 {
				// Ordinal import
				ordinal := uint16(thunk & 0xFFFF)
				functions = append(functions, ImportedFunction{Ordinal: ordinal})
			} else {
				// Name import - thunk is RVA to IMAGE_IMPORT_BY_NAME
				name, err := pe.readImportByName(uint32(thunk))
				if err != nil {
					// Still add as ordinal if name read fails
					functions = append(functions, ImportedFunction{})
				} else {
					functions = append(functions, ImportedFunction{Name: name})
				}
			}
			pos += int64(thunkSize)
		}
	} else {
		// PE32: each thunk entry is 32 bits (DWORD)
		thunkSize := 4
		ordinalMask := uint32(1 << 31)

		pos := int64(offset)
		for {
			if _, err := pe.reader.Seek(pos, io.SeekStart); err != nil {
				return nil, err
			}
			var thunk uint32
			if err := binary.Read(pe.reader, binary.LittleEndian, &thunk); err != nil {
				return nil, err
			}
			if thunk == 0 {
				break
			}

			if thunk&ordinalMask != 0 {
				ordinal := uint16(thunk & 0xFFFF)
				functions = append(functions, ImportedFunction{Ordinal: ordinal})
			} else {
				name, err := pe.readImportByName(thunk)
				if err != nil {
					functions = append(functions, ImportedFunction{})
				} else {
					functions = append(functions, ImportedFunction{Name: name})
				}
			}
			pos += int64(thunkSize)
		}
	}

	return functions, nil
}

// readImportByName reads the function name from an IMAGE_IMPORT_BY_NAME structure.
func (pe *PEFile) readImportByName(rva uint32) (string, error) {
	offset, err := pe.RVAtoOffset(rva)
	if err != nil {
		return "", err
	}

	if _, err := pe.reader.Seek(int64(offset), io.SeekStart); err != nil {
		return "", err
	}

	// Read hint (2 bytes)
	var hint uint16
	if err := binary.Read(pe.reader, binary.LittleEndian, &hint); err != nil {
		return "", err
	}
	_ = hint

	// Read null-terminated name
	var nameBytes []byte
	tmp := make([]byte, 1)
	for {
		if _, err := pe.reader.Read(tmp); err != nil {
			return "", err
		}
		if tmp[0] == 0 {
			break
		}
		nameBytes = append(nameBytes, tmp[0])
	}

	return string(nameBytes), nil
}
