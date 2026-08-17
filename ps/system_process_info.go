//go:build windows

package ps

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// ProcessSysInfo holds data from SYSTEM_PROCESS_INFORMATION.
type ProcessSysInfo struct {
	PID         uint32
	PPID        uint32
	Name        string // Process name (from ImageName basename)
	ImagePathNT string // NT device path from ImageName (may be empty on some systems)
	CreateTime  int64  // Unix timestamp (seconds)
	UserTime    int64  // Cumulative user time (100-ns ticks), for CPU delta
	KernelTime  int64  // Cumulative kernel time (100-ns ticks), for CPU delta
	HandleCount uint32
	SessionID   uint32
	ThreadCount uint32
}

// EnumPids returns all process PIDs via EnumProcesses (PSAPI).
// Unlike CreateToolhelp32Snapshot, EnumProcesses returns ALL PIDs
// even when called from a 32-bit WoW64 process on 64-bit Windows.
func EnumPids() ([]uint32, error) {
	bufSize := uint32(1024)
	pids := make([]uint32, bufSize)

	for {
		var needed uint32
		err := windows.EnumProcesses(pids, &needed)
		if err != nil {
			return nil, fmt.Errorf("EnumProcesses failed: %w", err)
		}
		count := int(needed) / 4
		if count < len(pids) {
			return pids[:count], nil
		}
		// Buffer too small — double and retry
		bufSize *= 2
		if bufSize > 65536 {
			return nil, fmt.Errorf("EnumProcesses: too many processes (%d)", bufSize)
		}
		pids = make([]uint32, bufSize)
	}
}

// Is64BitProcess returns true if the target process is a 64-bit process.
// Returns false and no error on 32-bit Windows (no 64-bit processes exist).
//
// Detection logic:
//   - On 32-bit OS (Intel/ARM arch) → all processes are 32-bit → returns false.
//   - On 64-bit OS:
//     a) If OpenProcess succeeds → use Is32BitProcess(h) (NtQueryInformationProcess
//        with ProcessWow64Information). On 64-bit native, returns false (not WoW64).
//     b) If OpenProcess fails → 64-bit process (blocked by WoW64 layer).
//        This is the primary detection path from a 32-bit WoW64 caller.
func Is64BitProcess(pid uint32) (bool, error) {
	if processorArchitecture == processorArchitectureIntel ||
		processorArchitecture == processorArchitectureArm {
		return false, nil
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// From WoW64: OpenProcess to a 64-bit process always fails with
		// ERROR_ACCESS_DENIED. This is the primary detection mechanism.
		return true, nil
	}
	defer windows.CloseHandle(h)

	return !Is32BitProcess(h), nil
}

// IsWow64Process returns true if the current process is running
// under the WoW64 emulator (i.e., a 32-bit process on 64-bit Windows).
func IsWow64Process() bool {
	var isWow64 bool
	err := windows.IsWow64Process(windows.CurrentProcess(), &isWow64)
	if err != nil {
		return false
	}
	return isWow64
}

// SystemProcessInfo calls NtQuerySystemInformation(SystemProcessInformation)
// and returns entries for all processes with available system-level info
// (PID, PPID, ImageName, CreateTime, HandleCount, SessionId, ThreadCount).
//
// This is especially useful for 64-bit processes that a 32-bit WoW64 caller
// cannot OpenProcess to query via the standard ps.* functions.
func SystemProcessInfo() ([]ProcessSysInfo, error) {
	bufSize := uint32(64 * 1024)
	buf := make([]byte, bufSize)

	for tries := 0; tries < 3; tries++ {
		var returnLen uint32
		_, err := winapi.ProcNtQuerySystemInformation.CallRet(
			5, // SystemProcessInformation
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(bufSize),
			uintptr(unsafe.Pointer(&returnLen)),
		)
		if err == nil {
			return parseSysProcessInfo(buf)
		}

		// STATUS_INFO_LENGTH_MISMATCH or STATUS_BUFFER_TOO_SMALL → enlarge
		bufSize = returnLen + 4096
		buf = make([]byte, bufSize)
	}

	return nil, fmt.Errorf("NtQuerySystemInformation(SystemProcessInformation) failed after retries")
}

// systemProcessInfo corresponds to the x86 layout of
// SYSTEM_PROCESS_INFORMATION (Vista+). The XP layout has the same
// byte offsets for all fields starting from CreateTime.
type systemProcessInfo struct {
	NextEntryOffset               uint32
	NumberOfThreads               uint32
	WorkingSetPrivateSize         int64
	HardFaultCount                uint32
	NumberOfThreadsHighWatermark  uint32
	CycleTime                     uint64
	CreateTime                    int64
	UserTime                      int64
	KernelTime                    int64
	ImageName                     nttypes.UnicodeString
	BasePriority                  int32
	UniqueProcessId               uintptr
	InheritedFromUniqueProcessId  uintptr
	HandleCount                   uint32
	SessionId                     uint32
	UniqueProcessKey              uintptr
	PeakVirtualSize               uintptr
	VirtualSize                   uintptr
	PageFaultCount                uint32
	PeakWorkingSetSize            uintptr
	WorkingSetSize                uintptr
	QuotaPeakPagedPoolUsage       uintptr
	QuotaPagedPoolUsage           uintptr
	QuotaPeakNonPagedPoolUsage    uintptr
	QuotaNonPagedPoolUsage        uintptr
	PagefileUsage                 uintptr
	PeakPagefileUsage             uintptr
	PrivatePageCount              uintptr
	ReadOperationCount            int64
	WriteOperationCount           int64
	OtherOperationCount           int64
	ReadTransferCount             int64
	WriteTransferCount            int64
	OtherTransferCount            int64
}

const sizeOfSystemProcessInfo = unsafe.Sizeof(systemProcessInfo{})

// parseSysProcessInfo walks the SYSTEM_PROCESS_INFORMATION linked list.
func parseSysProcessInfo(buf []byte) ([]ProcessSysInfo, error) {
	var results []ProcessSysInfo
	offset := 0

	for {
		if offset+int(sizeOfSystemProcessInfo) > len(buf) {
			break
		}
		spi := (*systemProcessInfo)(unsafe.Pointer(&buf[offset]))
		pid := uint32(spi.UniqueProcessId)

		if pid != 0 { // PID 0 = Idle process, skip
			info := ProcessSysInfo{
				PID:         pid,
				PPID:        uint32(spi.InheritedFromUniqueProcessId),
				CreateTime:  spi.CreateTime / 1e7, // FILETIME (100ns) → seconds
				UserTime:    spi.UserTime,         // cumulative 100-ns ticks
				KernelTime:  spi.KernelTime,       // cumulative 100-ns ticks
				HandleCount: spi.HandleCount,
				SessionID:   spi.SessionId,
				ThreadCount: spi.NumberOfThreads,
			}
			info.Name, info.ImagePathNT = extractImageName(spi.ImageName)
			results = append(results, info)
		}

		if spi.NextEntryOffset == 0 {
			break
		}
		offset += int(spi.NextEntryOffset)
	}

	return results, nil
}

// extractImageName reads the UNICODE_STRING buffer and returns
// (basename, fullPathNT). The ImageName field may contain a full NT
// device path (Win8+) or just the executable name.
func extractImageName(u nttypes.UnicodeString) (string, string) {
	if u.Buffer == nil || u.Length == 0 {
		return "", ""
	}
	// Length is in bytes; max safe read
	n := int(u.Length) / 2
	if n > 1024 {
		n = 1024
	}
	sh := make([]uint16, n)
	copy(sh, unsafe.Slice(u.Buffer, n))
	raw := windows.UTF16ToString(sh)
	if raw == "" {
		return "", ""
	}

	// Check if it's an NT device path (starts with \)
	if len(raw) > 0 && raw[0] == '\\' {
		// Extract basename
		name := raw
		if idx := lastIndexByte(raw, '\\'); idx >= 0 {
			name = raw[idx+1:]
		}
		return name, raw
	}

	// Just a plain executable name
	return raw, ""
}

func lastIndexByte(s string, c byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == c {
			return i
		}
	}
	return -1
}
