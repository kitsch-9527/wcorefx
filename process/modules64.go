//go:build windows && 386

package process

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// modules64 enumerates modules of a 64-bit target process by walking its 64-bit PEB.
// Uses NtWow64QueryInformationProcess64 + NtWow64ReadVirtualMemory64 directly.
// This works cross-bitness (32-bit watcher, 64-bit target), unlike EnumProcessModulesEx.
func modules64(pid uint32) ([]ModuleInfo, error) {
	h, err := windows.OpenProcess(
		windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ,
		false, pid,
	)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	// Step 1: Get 64-bit PEB address via NtWow64QueryInformationProcess64
	pebAddr, err := queryPebAddress64(syscall.Handle(h))
	if err != nil {
		return nil, fmt.Errorf("queryPebAddress64: %w", err)
	}
	if pebAddr == 0 {
		return nil, fmt.Errorf("PEB address is 0")
	}

	// Step 2: Read Ldr from PEB64 at offset 0x018
	ldrAddr, err := readQword(syscall.Handle(h), pebAddr+0x018)
	if err != nil || ldrAddr == 0 {
		return nil, fmt.Errorf("read Ldr from PEB failed: %w", err)
	}

	// Step 3: Read InLoadOrderModuleList.Flink at LDR+0x010
	flink, err := readQword(syscall.Handle(h), ldrAddr+0x010)
	if err != nil || flink == 0 {
		return nil, fmt.Errorf("read Flink from LDR failed: %w", err)
	}

	// Step 4: Walk the module list
	// LDR_DATA_TABLE_ENTRY64 offsets:
	//   0x000: InLoadOrderLinks.Flink (8)
	//   0x008: InLoadOrderLinks.Blink (8)
	//   0x030: DllBase (8)
	//   0x040: SizeOfImage (4)
	//   0x048: FullDllName.Length (2)
	//   0x04A: FullDllName.MaxLength (2)
	//   0x050: FullDllName.Buffer (8)
	//   0x058: BaseDllName.Length (2)
	//   0x05A: BaseDllName.MaxLength (2)
	//   0x060: BaseDllName.Buffer (8)
	firstEntry := flink
	entry := flink
	visitedFirst := false

	var modules []ModuleInfo

	for entry != 0 {
		if entry == firstEntry {
			if visitedFirst {
				break
			}
			visitedFirst = true
		}

		// Read DllBase (8 bytes at offset 0x030)
		dllBase, err := readQword(syscall.Handle(h), entry+0x030)
		if err != nil {
			break
		}

		// Read SizeOfImage (4 bytes at offset 0x040)
		size32, err := readDword(syscall.Handle(h), entry+0x040)
		if err != nil {
			break
		}

		// Read BaseDllName.Length (2 bytes at offset 0x058) and Buffer (8 bytes at 0x060)
		nameLen, err := readWord(syscall.Handle(h), entry+0x058)
		if err != nil {
			break
		}
		var nameBufAddr uint64
		if nameLen > 0 {
			nameBufAddr, err = readQword(syscall.Handle(h), entry+0x060)
			if err != nil {
				break
			}
		}

		// Read FullDllName.Length (2 bytes at offset 0x048) and Buffer (8 bytes at 0x050)
		fullLen, err := readWord(syscall.Handle(h), entry+0x048)
		if err != nil {
			break
		}
		var fullBufAddr uint64
		if fullLen > 0 {
			fullBufAddr, err = readQword(syscall.Handle(h), entry+0x050)
			if err != nil {
				break
			}
		}

		// Read short name (BaseDllName)
		var name string
		if nameBufAddr != 0 && nameLen > 0 {
			name = readUTF16String(syscall.Handle(h), nameBufAddr, int(nameLen))
		}

		// Read full path (FullDllName)
		var path string
		if fullBufAddr != 0 && fullLen > 0 {
			path = readUTF16String(syscall.Handle(h), fullBufAddr, int(fullLen))
		}

		if name == "" && path != "" {
			// extract filename from path
			pathClean := strings.ReplaceAll(path, "\\", "/")
			if idx := strings.LastIndex(pathClean, "/"); idx >= 0 {
				name = path[idx+1:]
			} else {
				name = path
			}
		}
		if name == "" {
			name = fmt.Sprintf("module_0x%X", dllBase)
		}

		modules = append(modules, ModuleInfo{
			Base: windows.Handle(uintptr(dllBase)),
			Size: size32,
			Path: path,
			Name: name,
		})

		// Move to next entry
		nextFlink, err := readQword(syscall.Handle(h), entry)
		if err != nil {
			break
		}
		if nextFlink == entry || nextFlink == 0 {
			break
		}
		entry = nextFlink
	}

	return modules, nil
}

// -------- 64-bit PE address space helpers --------

// queryPebAddress64 retrieves the 64-bit PEB base address via NtWow64QueryInformationProcess64.
func queryPebAddress64(h syscall.Handle) (uint64, error) {
	var pbi64 struct {
		Reserved1      uint64
		PebBaseAddress uint64
		Reserved2      [4]uint64
	}
	err := callNtWow64QueryInfo(h, unsafe.Pointer(&pbi64), uint32(unsafe.Sizeof(pbi64)))
	if err != nil {
		return 0, err
	}
	return pbi64.PebBaseAddress, nil
}

// readQword reads a uint64 from a 64-bit address in the target process.
func readQword(h syscall.Handle, addr uint64) (uint64, error) {
	var buf [8]byte
	n, err := callNtWow64ReadVM(h, addr, buf[:])
	if err != nil {
		return 0, err
	}
	if n < 8 {
		return 0, fmt.Errorf("short read: %d bytes", n)
	}
	return uint64(buf[0]) | uint64(buf[1])<<8 | uint64(buf[2])<<16 | uint64(buf[3])<<24 |
		uint64(buf[4])<<32 | uint64(buf[5])<<40 | uint64(buf[6])<<48 | uint64(buf[7])<<56, nil
}

// readDword reads a uint32 from a 64-bit address in the target process.
func readDword(h syscall.Handle, addr uint64) (uint32, error) {
	var buf [4]byte
	n, err := callNtWow64ReadVM(h, addr, buf[:])
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, fmt.Errorf("short read: %d bytes", n)
	}
	return uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24, nil
}

// readWord reads a uint16 from a 64-bit address in the target process.
func readWord(h syscall.Handle, addr uint64) (uint16, error) {
	var buf [2]byte
	n, err := callNtWow64ReadVM(h, addr, buf[:])
	if err != nil {
		return 0, err
	}
	if n < 2 {
		return 0, fmt.Errorf("short read: %d bytes", n)
	}
	return uint16(buf[0]) | uint16(buf[1])<<8, nil
}

// readUTF16String reads a UTF-16 string from a 64-bit address.
func readUTF16String(h syscall.Handle, addr uint64, byteLen int) string {
	if byteLen <= 0 {
		return ""
	}
	buf := make([]byte, byteLen)
	_, err := callNtWow64ReadVM(h, addr, buf)
	if err != nil {
		return ""
	}
	// Ensure even length
	u16 := make([]uint16, byteLen/2)
	for i := range u16 {
		u16[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	return windows.UTF16ToString(u16)
}
