//go:build windows

package ps

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/nttypes"
	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

var (
	procGetNativeSystemInfo  = winapi.NewProc("kernel32.dll", "GetNativeSystemInfo")
	processorArchitecture    uint
)

func init() {
	var sInfo nttypes.SystemInfo
	procGetNativeSystemInfo.Call(uintptr(unsafe.Pointer(&sInfo)))
	processorArchitecture = uint(sInfo.WProcessorArchitecture)
}

// Is32BitProcess checks if the target process is a 32-bit process.
// On 32-bit hosts all processes are 32-bit. On 64-bit hosts it checks
// the ProcessWow64Information flag via NtQueryInformationProcess.
func Is32BitProcess(h windows.Handle) bool {
	if processorArchitecture == processorArchitectureIntel ||
		processorArchitecture == processorArchitectureArm {
		return true
	}
	var wow64 uint32
	var retLen uint32
	_, err := procNtQueryInformationProcess.CallRet(
		uintptr(h),
		processWow64Information,
		uintptr(unsafe.Pointer(&wow64)),
		uintptr(unsafe.Sizeof(wow64)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if err != nil {
		return false
	}
	return wow64 != 0
}
