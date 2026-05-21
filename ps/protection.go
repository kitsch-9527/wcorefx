//go:build windows

package ps

import (
	"fmt"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// ProcessProtectionSigner identifies the signer type for a protected process.
type ProcessProtectionSigner uint8

const (
	SignerNone          ProcessProtectionSigner = 0
	SignerAuthenticode  ProcessProtectionSigner = 1
	SignerCodeGen       ProcessProtectionSigner = 2
	SignerAntimalware   ProcessProtectionSigner = 3
	SignerLsa           ProcessProtectionSigner = 4
	SignerWindows       ProcessProtectionSigner = 5
	SignerWinTcb        ProcessProtectionSigner = 6
	SignerWinSystem     ProcessProtectionSigner = 7
	SignerApp           ProcessProtectionSigner = 8
)

// ProcessProtection describes the protection level of a process (PPL).
type ProcessProtection struct {
	Raw    uint8
	Level  uint8
	Type   uint8
	Signer ProcessProtectionSigner
}

const (
	processProtectionInfo = 61
)

// ProtectionLevel queries the process protection (PPL) level for the given PID.
// Returns nil protection and nil error for unprotected processes.
// Returns an error on Windows versions older than 8.1.
func ProtectionLevel(pid uint32) (*ProcessProtection, error) {
	if !isWin8Point1OrLater() {
		return nil, fmt.Errorf("ProcessProtectionInfo requires Windows 8.1 or later")
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	var raw uint8
	var retLen uint32
	_, err = winapi.ProcNtQueryInformationProcess.CallRet(
		uintptr(h),
		processProtectionInfo,
		uintptr(unsafe.Pointer(&raw)),
		uintptr(unsafe.Sizeof(raw)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if err != nil {
		return nil, fmt.Errorf("NtQueryInformationProcess failed: %w", err)
	}

	level := raw & 0x07
	if level == 0 {
		return nil, nil
	}

	return &ProcessProtection{
		Raw:    raw,
		Level:  level,
		Type:   (raw >> 3) & 0x01,
		Signer: ProcessProtectionSigner(raw >> 4),
	}, nil
}

func isWin8Point1OrLater() bool {
	var major, minor, build uint32
	winapi.ProcRtlGetNtVersionNumbers.Call(
		uintptr(unsafe.Pointer(&major)),
		uintptr(unsafe.Pointer(&minor)),
		uintptr(unsafe.Pointer(&build)),
	)
	if major > 6 {
		return true
	}
	if major == 6 && minor >= 3 {
		return true
	}
	return false
}
