//go:build windows

package memscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/kitsch-9527/wcorefx/pefile"
	"github.com/kitsch-9527/wcorefx/process"
)

// Index of the data directories of a PE file that this package reads.
const (
	exportDirectory = iota
	importDirectory
)

// Hooks reports the functions of the process that lead somewhere else.
//
// For every module, it compares the entry of every exported function with
// the instructions that hooks leave there. With WithIATHooks, it also
// reports the import entries that lead outside every module that the
// process has loaded. A module whose file cannot be read or that has no
// exports is not examined.
func (s *Scanner) Hooks() []Hook {
	var hooks []Hook
	for _, module := range s.modules {
		if module.Path == "" {
			continue
		}
		file, err := pefile.Open(module.Path)
		if err != nil {
			continue
		}
		exports, err := file.Exports()
		if err != nil || exports == nil {
			continue
		}
		hooks = append(hooks, s.inlineHooks(module, file, exports.Functions)...)
		if s.importHooks {
			hooks = append(hooks, s.importHooksOf(module, file)...)
		}
	}
	return hooks
}

// inlineHooks reports the exported functions of the module whose entry
// starts with the instructions of a hook.
func (s *Scanner) inlineHooks(module process.Module, file *pefile.File, functions []pefile.ExportedFunction) []Hook {
	codeBase, code, err := s.codeSection(module, file)
	if err != nil {
		return nil
	}
	exportStart, exportSize := dataDirectory(file, exportDirectory)

	var hooks []Hook
	for _, function := range functions {
		// An export that lies in the export directory forwards to
		// another module. It is not the entry of a function.
		if function.Address >= exportStart && function.Address < exportStart+exportSize {
			continue
		}
		address := module.Base + uint64(function.Address)
		if address < codeBase {
			continue
		}
		offset := address - codeBase
		if offset >= uint64(len(code)) {
			continue
		}

		entry := code[offset:minInt(int(offset)+hookBytes, len(code))]
		var hook Hook
		var found bool
		if file.Is64 {
			hook, found = matchHookAMD64(entry, uintptr(address))
		} else {
			hook, found = matchHook386(entry, uintptr(address))
		}
		if !found {
			continue
		}
		hook.Module, hook.Function, hook.Bytes = module.Name, function.Name, entry
		hooks = append(hooks, hook)
	}
	return hooks
}

// dataDirectory returns the address and the size of the data directory at
// the index of the PE file.
func dataDirectory(file *pefile.File, index int) (address, size uint32) {
	if file.OptionalHeader64 != nil {
		directory := file.OptionalHeader64.DataDirectory[index]
		return directory.VirtualAddress, directory.Size
	}
	if file.OptionalHeader32 != nil {
		directory := file.OptionalHeader32.DataDirectory[index]
		return directory.VirtualAddress, directory.Size
	}
	return 0, 0
}

// codeSection returns the address and the content of the code section of
// the module as the process holds it in memory.
func (s *Scanner) codeSection(module process.Module, file *pefile.File) (uint64, []byte, error) {
	for _, section := range file.Sections {
		if string(bytes.TrimRight(section.Name[:], "\x00")) != ".text" {
			continue
		}
		address := module.Base + uint64(section.VirtualAddress)
		data, err := s.read(uintptr(address), int(section.VirtualSize))
		if err != nil {
			return 0, nil, fmt.Errorf("read the code section at %#x: %w", address, err)
		}
		return address, data, nil
	}
	return 0, nil, fmt.Errorf("%s has no code section", module.Name)
}

// importHooksOf reports the import entries of the module that lead outside
// every module that the process has loaded.
func (s *Scanner) importHooksOf(module process.Module, file *pefile.File) []Hook {
	imports, err := file.Imports()
	if err != nil || len(imports) == 0 {
		return nil
	}
	// In memory, the import directory holds one descriptor per library,
	// which names the table of the import entries of that library.
	directory, size := dataDirectory(file, importDirectory)
	if directory == 0 || size < importDescriptorSize {
		return nil
	}
	descriptors, err := s.read(uintptr(module.Base)+uintptr(directory), int(size))
	if err != nil {
		return nil
	}

	entrySize := 4
	if file.Is64 {
		entrySize = 8
	}

	var hooks []Hook
	for i, library := range imports {
		descriptor := descriptors[i*importDescriptorSize:]
		if len(descriptor) < importDescriptorSize {
			break
		}
		// FirstThunk is the address of the table of import entries.
		table := binary.LittleEndian.Uint32(descriptor[16:20])
		if table == 0 {
			continue
		}
		tableBase := uintptr(module.Base) + uintptr(table)
		entries, err := s.read(tableBase, len(library.Functions)*entrySize)
		if err != nil {
			continue
		}

		libraryModule, ok := s.moduleNamed(library.DllName)
		if !ok {
			continue
		}
		exported := s.exportAddresses(libraryModule)
		for j, function := range library.Functions {
			entry := entries[j*entrySize:][:entrySize]
			var target uintptr
			if file.Is64 {
				target = uintptr(binary.LittleEndian.Uint64(entry))
			} else {
				target = uintptr(binary.LittleEndian.Uint32(entry))
			}
			// An entry leads to an export of its library, or into a
			// module: a forwarded export, or a function that the
			// library does not export. Anything else is a redirection.
			if target == 0 || exported[target] || s.ranges.contains(target) {
				continue
			}
			name := function.Name
			if name == "" {
				name = fmt.Sprintf("ordinal %d", function.Ordinal)
			}
			hooks = append(hooks, Hook{
				Module:   libraryModule.Name,
				Function: name,
				Address:  tableBase + uintptr(j*entrySize),
				Type:     HookImport,
				Target:   target,
				Severity: SeverityCritical,
			})
		}
	}
	return hooks
}

// importDescriptorSize is the size of an IMAGE_IMPORT_DESCRIPTOR.
const importDescriptorSize = 20

// moduleNamed returns the module with the file name name, ignoring the case.
func (s *Scanner) moduleNamed(name string) (process.Module, bool) {
	for _, module := range s.modules {
		if strings.EqualFold(module.Name, name) {
			return module, true
		}
	}
	return process.Module{}, false
}

// exportAddresses returns the addresses at which the module exports its
// functions in the process.
func (s *Scanner) exportAddresses(module process.Module) map[uintptr]bool {
	file, err := pefile.Open(module.Path)
	if err != nil {
		return nil
	}
	exports, err := file.Exports()
	if err != nil || exports == nil {
		return nil
	}
	exportStart, exportSize := dataDirectory(file, exportDirectory)

	addresses := make(map[uintptr]bool, len(exports.Functions))
	for _, function := range exports.Functions {
		if function.Address >= exportStart && function.Address < exportStart+exportSize {
			continue
		}
		addresses[uintptr(module.Base)+uintptr(function.Address)] = true
	}
	return addresses
}

// hookBytes is the number of bytes at the entry of a function that
// matchHookAMD64 and matchHook386 look at.
const hookBytes = 20

// matchHookAMD64 reports the hook that the 64-bit code at address starts
// with.
func matchHookAMD64(code []byte, address uintptr) (Hook, bool) {
	if hook, ok := matchJumpOrCall(code, address); ok {
		return hook, true
	}
	switch {
	case len(code) >= 6 && code[0] == 0xff && code[1] == 0x25:
		// jmp [rip+offset]: the instruction loads the pointer that lies
		// at offset from its end and jumps there.
		offset := int64(int32(binary.LittleEndian.Uint32(code[2:6])))
		return Hook{Type: HookJumpIndirect, Target: uintptr(int64(address) + offset + 6), Severity: SeverityMedium}, true
	case len(code) >= 12 && code[0] == 0x48 && code[1] == 0xb8 && code[10] == 0xff && code[11] == 0xe0:
		// mov rax, imm64; jmp rax
		target := uintptr(binary.LittleEndian.Uint64(code[2:10]))
		return Hook{Type: HookMoveJump, Target: target, Severity: SeverityHigh}, true
	case len(code) >= 13 && code[0] == 0x49 && code[1] == 0xbb && code[10] == 0x41 && code[11] == 0xff && code[12] == 0xe3:
		// mov r11, imm64; jmp r11
		target := uintptr(binary.LittleEndian.Uint64(code[2:10]))
		return Hook{Type: HookMoveJump, Target: target, Severity: SeverityHigh}, true
	}
	return Hook{}, false
}

// matchHook386 reports the hook that the 32-bit code at address starts
// with.
func matchHook386(code []byte, address uintptr) (Hook, bool) {
	if hook, ok := matchJumpOrCall(code, address); ok {
		return hook, true
	}
	switch {
	case len(code) >= 6 && code[0] == 0x68 && code[5] == 0xc3:
		// push imm32; ret
		target := uintptr(binary.LittleEndian.Uint32(code[1:5]))
		return Hook{Type: HookPushReturn, Target: target, Severity: SeverityMedium}, true
	case len(code) >= 8 && code[0] == 0x8b && code[1] == 0xff && code[2] == 0x68 && code[7] == 0xc3:
		// mov edi, edi; push imm32; ret: a patch in the space that the
		// function keeps for hot patching.
		target := uintptr(binary.LittleEndian.Uint32(code[3:7]))
		return Hook{Type: HookHotPatch, Target: target, Severity: SeverityMedium}, true
	case len(code) >= 6 && code[0] == 0xff && code[1] == 0x25:
		// jmp [imm32]: the instruction jumps to the pointer that lies at
		// the address in it.
		target := uintptr(binary.LittleEndian.Uint32(code[2:6]))
		return Hook{Type: HookJumpIndirect, Target: target, Severity: SeverityMedium}, true
	}
	return Hook{}, false
}

// matchJumpOrCall reports a jump or a call at the start of code that leads
// to an address relative to the instruction.
func matchJumpOrCall(code []byte, address uintptr) (Hook, bool) {
	if len(code) < 5 {
		return Hook{}, false
	}
	offset := int64(int32(binary.LittleEndian.Uint32(code[1:5])))
	target := uintptr(int64(address) + offset + 5)
	switch code[0] {
	case 0xe9:
		return Hook{Type: HookJump, Target: target, Severity: SeverityHigh}, true
	case 0xe8:
		return Hook{Type: HookCall, Target: target, Severity: SeverityMedium}, true
	}
	return Hook{}, false
}
