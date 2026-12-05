//go:build windows

package process

import (
	"fmt"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// MiniDumpType specifies the amount of information to include in the dump file.
type MiniDumpType uint32

const (
	MiniDumpNormal              MiniDumpType = 0
	MiniDumpWithFullMemory      MiniDumpType = 0x2
	MiniDumpWithHandleData      MiniDumpType = 0x400
	MiniDumpWithUnloadedModules MiniDumpType = 0x80
	MiniDumpWithFullMemoryInfo  MiniDumpType = 0x800
)

// MiniDump writes a minidump of the specified process to the specified file.
func MiniDump(pid uint32, file string, dumpType MiniDumpType) error {
	hProcess, err := windows.OpenProcess(
		windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ,
		false, pid,
	)
	if err != nil {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(hProcess)

	hFile, err := windows.CreateFile(
		windows.StringToUTF16Ptr(file),
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.CREATE_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return fmt.Errorf("CreateFile failed: %w", err)
	}
	defer windows.CloseHandle(hFile)

	err = winapi.ProcMiniDumpWriteDump.Call(
		uintptr(hProcess),
		uintptr(pid),
		uintptr(hFile),
		uintptr(dumpType),
		0, 0, 0,
	)
	if err != nil {
		return fmt.Errorf("MiniDumpWriteDump failed: %w", err)
	}
	return nil
}
