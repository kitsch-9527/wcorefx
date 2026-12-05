//go:build windows && 386

package directsys

import (
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ---------- 64-bit structure field offsets ----------
//
// PROCESS_BASIC_INFORMATION64:
//   Offset 0x00: ExitStatus (4) + padding (4)
//   Offset 0x08: PebBaseAddress (8)   ← PEB64 address
//   Offset 0x10: AffinityMask (8)
//   Offset 0x18: BasePriority (4) + padding (4)
//   Offset 0x20: UniqueProcessId (8)
//   Offset 0x28: InheritedFromUniqueProcessId (8)
// Total: 48 bytes
//
// PEB64: Ldr at offset 0x018
// PEB_LDR_DATA64: InLoadOrderModuleList.Flink at offset 0x010
// LDR_DATA_TABLE_ENTRY64:
//   Offset 0x030: DllBase (8)
//   Offset 0x040: SizeOfImage (4) + padding (4)
//   Offset 0x048: FullDllName (UNICODE_STRING64: 2+2+4+8 = 16 bytes)
//   Offset 0x058: BaseDllName.Length (2)
//   Offset 0x05A: BaseDllName.MaxLength (2)
//   Offset 0x05C: padding (4)
//   Offset 0x060: BaseDllName.Buffer (8)

// lazily resolved WoW64 helper function addresses.
var (
	_wow64ReadProc      uintptr
	_wow64QueryInfoProc uintptr
	_wow64Handle        uintptr // cached handle to current process for WoW64 reads
	_wow64InitOnce      bool
)

func ensureWow64Procs() {
	if _wow64InitOnce {
		return
	}
	_wow64InitOnce = true
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	_wow64ReadProc = ntdll.NewProc("NtWow64ReadVirtualMemory64").Addr()
	_wow64QueryInfoProc = ntdll.NewProc("NtWow64QueryInformationProcess64").Addr()

	// Open a real handle to the current process (pseudo-handle doesn't work with WoW64 reads).
	var h uintptr
	cid := struct {
		UniqueProcess uint32
		UniqueThread  uint32
	}{UniqueProcess: windows.GetCurrentProcessId()}
	oa := struct {
		Length             uint32
		RootDirectory      uint32
		ObjectName         uint32
		Attributes         uint32
		SecurityDescriptor uint32
		SecurityQoS        uint32
	}{Length: 24}
	status := NtOpenProcess(
		unsafe.Pointer(&h),
		0x0010|0x0400, // PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
		unsafe.Pointer(&oa),
		unsafe.Pointer(&cid),
	)
	if int32(status) >= 0 {
		_wow64Handle = h
	}
}

// readQword64 reads a uint64 from a 64-bit address using NtWow64ReadVirtualMemory64.
func readQword64(addr uint64) (uint64, error) {
	ensureWow64Procs()
	if _wow64ReadProc == 0 || _wow64Handle == 0 {
		return 0, syscall.Errno(127)
	}
	var buf [8]byte
	var bytesRead uint64
	r1, _, _ := syscall.SyscallN(_wow64ReadProc,
		_wow64Handle,
		uintptr(addr), uintptr(addr>>32),
		uintptr(unsafe.Pointer(&buf[0])),
		8, 0,
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if int32(r1) < 0 {
		return 0, ntstatusError(uint32(r1))
	}
	return uint64(buf[0]) | uint64(buf[1])<<8 | uint64(buf[2])<<16 | uint64(buf[3])<<24 |
		uint64(buf[4])<<32 | uint64(buf[5])<<40 | uint64(buf[6])<<48 | uint64(buf[7])<<56, nil
}

// readBuf64 reads bytes from a 64-bit address.
func readBuf64(addr uint64, size int) ([]byte, error) {
	ensureWow64Procs()
	if _wow64ReadProc == 0 || _wow64Handle == 0 {
		return nil, syscall.Errno(127)
	}
	buf := make([]byte, size)
	var bytesRead uint64
	r1, _, _ := syscall.SyscallN(_wow64ReadProc,
		_wow64Handle,
		uintptr(addr), uintptr(addr>>32),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size), 0,
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if int32(r1) < 0 {
		return nil, ntstatusError(uint32(r1))
	}
	return buf, nil
}

type ntstatusError uint32

func (e ntstatusError) Error() string {
	return "NTSTATUS: 0x" + toHex(uint32(e))
}

func toHex(v uint32) string {
	const hex = "0123456789ABCDEF"
	b := []byte{'0', 'x', '0', '0', '0', '0', '0', '0', '0', '0'}
	for i := 9; i >= 2; i-- {
		b[i] = hex[v&0xF]
		v >>= 4
	}
	return string(b)
}

// ---------- Public API ----------

// getNTDLL64 finds the 64-bit ntdll base address.
// Returns (ntdllBase, 0). Returns 0 if not found.
func getNTDLL64() (uint64, uint64) {
	ensureWow64Procs()
	if _wow64QueryInfoProc == 0 {
		return 0, 0
	}

	var pbi [48]byte
	var retLen uint32
	r1, _, _ := syscall.SyscallN(_wow64QueryInfoProc,
		^uintptr(0), // CurrentProcess (pseudo-handle works for this function)
		0,
		uintptr(unsafe.Pointer(&pbi[0])),
		uintptr(len(pbi)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if int32(r1) < 0 {
		return 0, 0
	}

	// PebBaseAddress at offset 0x08.
	pebAddr := uint64(pbi[0x08]) | uint64(pbi[0x09])<<8 |
		uint64(pbi[0x0A])<<16 | uint64(pbi[0x0B])<<24 |
		uint64(pbi[0x0C])<<32 | uint64(pbi[0x0D])<<40 |
		uint64(pbi[0x0E])<<48 | uint64(pbi[0x0F])<<56
	if pebAddr == 0 {
		return 0, 0
	}

	// Read Ldr from PEB64 at offset 0x018.
	ldrAddr, err := readQword64(pebAddr + 0x018)
	if err != nil || ldrAddr == 0 {
		return 0, 0
	}

	// Read InLoadOrderModuleList.Flink at LDR+0x010.
	flink, err := readQword64(ldrAddr + 0x010)
	if err != nil || flink == 0 {
		return 0, 0
	}

	// Walk module list.
	firstEntry := flink
	entry := flink
	visitedFirst := false
	for entry != 0 {
		if entry == firstEntry {
			if visitedFirst {
				break
			}
			visitedFirst = true
		}

		dllBase, err := readQword64(entry + 0x030)
		if err != nil {
			break
		}

		// Read BaseDllName.Length (2 bytes at entry+0x058).
		var lenBuf [2]byte
		var br uint64
		r1, _, _ := syscall.SyscallN(_wow64ReadProc,
			_wow64Handle,
			uintptr(entry+0x058), uintptr((entry+0x058)>>32),
			uintptr(unsafe.Pointer(&lenBuf[0])),
			2, 0,
			uintptr(unsafe.Pointer(&br)),
		)
		if int32(r1) < 0 {
			break
		}
		nameLen := uint16(lenBuf[0]) | uint16(lenBuf[1])<<8
		if nameLen == 0 {
			nextFlink, _ := readQword64(entry)
			if nextFlink == entry || nextFlink == 0 {
				break
			}
			entry = nextFlink
			continue
		}

		// Read BaseDllName.Buffer at entry+0x060.
		nameBufAddr, err := readQword64(entry + 0x060)
		if err != nil || nameBufAddr == 0 {
			nextFlink, _ := readQword64(entry)
			if nextFlink == entry || nextFlink == 0 {
				break
			}
			entry = nextFlink
			continue
		}

		// Read module name.
		nameData, err := readBuf64(nameBufAddr, int(nameLen))
		if err != nil || len(nameData) < 2 {
			nextFlink, _ := readQword64(entry)
			if nextFlink == entry || nextFlink == 0 {
				break
			}
			entry = nextFlink
			continue
		}

		u16 := make([]uint16, len(nameData)/2)
		for i := range u16 {
			if 2*i+1 < len(nameData) {
				u16[i] = uint16(nameData[2*i]) | uint16(nameData[2*i+1])<<8
			}
		}
		name := windows.UTF16ToString(u16)

		if strings.EqualFold(name, "ntdll.dll") {
			return dllBase, 0
		}

		nextFlink, _ := readQword64(entry)
		if nextFlink == entry || nextFlink == 0 {
			break
		}
		entry = nextFlink
	}

	return 0, 0
}

// getProcAddress64 resolves a function address in a 64-bit module by parsing its
// PE export directory. Uses NtWow64ReadVirtualMemory64 for all reads.
func getProcAddress64(hMod uint64, name string) uint64 {
	if hMod == 0 || name == "" {
		return 0
	}

	// Read DOS header (64 bytes) to find e_lfanew at offset 0x3C.
	dosBuf, err := readBuf64(hMod, 0x40)
	if err != nil {
		return 0
	}
	e_lfanew := uint64(uint32(dosBuf[0x3C]) | uint32(dosBuf[0x3D])<<8 |
		uint32(dosBuf[0x3E])<<16 | uint32(dosBuf[0x3F])<<24)

	// Read NT headers up to DataDirectory[0].
	ntBuf, err := readBuf64(hMod+e_lfanew, 0x90)
	if err != nil {
		return 0
	}

	exportRVA := uint64(uint32(ntBuf[0x88]) | uint32(ntBuf[0x89])<<8 |
		uint32(ntBuf[0x8A])<<16 | uint32(ntBuf[0x8B])<<24)
	if exportRVA == 0 {
		return 0
	}

	// Read IMAGE_EXPORT_DIRECTORY (40 bytes).
	iedBuf, err := readBuf64(hMod+exportRVA, 40)
	if err != nil {
		return 0
	}

	numFuncs := uint32(iedBuf[0x14]) | uint32(iedBuf[0x15])<<8 |
		uint32(iedBuf[0x16])<<16 | uint32(iedBuf[0x17])<<24
	numNames := uint32(iedBuf[0x18]) | uint32(iedBuf[0x19])<<8 |
		uint32(iedBuf[0x1A])<<16 | uint32(iedBuf[0x1B])<<24
	addrOfFuncs := uint64(uint32(iedBuf[0x1C]) | uint32(iedBuf[0x1D])<<8 |
		uint32(iedBuf[0x1E])<<16 | uint32(iedBuf[0x1F])<<24)
	addrOfNames := uint64(uint32(iedBuf[0x20]) | uint32(iedBuf[0x21])<<8 |
		uint32(iedBuf[0x22])<<16 | uint32(iedBuf[0x23])<<24)
	addrOfOrdinals := uint64(uint32(iedBuf[0x24]) | uint32(iedBuf[0x25])<<8 |
		uint32(iedBuf[0x26])<<16 | uint32(iedBuf[0x27])<<24)

	if numFuncs == 0 || numNames == 0 || addrOfFuncs == 0 || addrOfNames == 0 {
		return 0
	}

	// Read function address table.
	funcBuf, err := readBuf64(hMod+addrOfFuncs, int(numFuncs*4))
	if err != nil {
		return 0
	}
	nameTable, err := readBuf64(hMod+addrOfNames, int(numNames*4))
	if err != nil {
		return 0
	}
	ordBuf, err := readBuf64(hMod+addrOfOrdinals, int(numNames*2))
	if err != nil {
		return 0
	}

	// Linear search for function name.
	fnameBuf := make([]byte, 128)
	for i := uint32(0); i < numNames; i++ {
		nameRVA := uint64(uint32(nameTable[i*4]) | uint32(nameTable[i*4+1])<<8 |
			uint32(nameTable[i*4+2])<<16 | uint32(nameTable[i*4+3])<<24)

		// Read function name (up to 128 bytes).
		fn, err := readBuf64(hMod+nameRVA, 128)
		if err != nil {
			continue
		}
		namelen := 0
		for namelen < 128 && fn[namelen] != 0 {
			fnameBuf[namelen] = fn[namelen]
			namelen++
		}
		if namelen == 0 {
			continue
		}

		if string(fnameBuf[:namelen]) == name {
			ordinal := uint16(ordBuf[i*2]) | uint16(ordBuf[i*2+1])<<8
			funcRVA := uint64(uint32(funcBuf[ordinal*4]) | uint32(funcBuf[ordinal*4+1])<<8 |
				uint32(funcBuf[ordinal*4+2])<<16 | uint32(funcBuf[ordinal*4+3])<<24)
			if funcRVA == 0 {
				return 0
			}
			return hMod + funcRVA
		}
	}
	return 0
}
