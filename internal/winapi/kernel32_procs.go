//go:build windows

package winapi

// kernel32.dll procedures.
var (
	ProcGetSystemTimes                   = NewProc("kernel32.dll", "GetSystemTimes")
	ProcGetNativeSystemInfo              = NewProc("kernel32.dll", "GetNativeSystemInfo")
	ProcGetTickCount64                   = NewProc("kernel32.dll", "GetTickCount64")
	ProcGlobalMemoryStatusEx             = NewProc("kernel32.dll", "GlobalMemoryStatusEx")
	ProcGetSystemDefaultLocaleName       = NewProc("kernel32.dll", "GetSystemDefaultLocaleName")
	ProcGetLogicalProcessorInformationEx = NewProc("kernel32.dll", "GetLogicalProcessorInformationEx")
	ProcGetProcessHandleCount            = NewProc("kernel32.dll", "GetProcessHandleCount")
	ProcGetProcessIoCounters             = NewProc("kernel32.dll", "GetProcessIoCounters")
	ProcGetPriorityClass                 = NewProc("kernel32.dll", "GetPriorityClass")
	ProcGetFinalPathNameByHandleW        = NewProc("kernel32.dll", "GetFinalPathNameByHandleW")
	ProcTerminateProcess                 = NewProc("kernel32.dll", "TerminateProcess")
	ProcVirtualQueryEx                   = NewProc("kernel32.dll", "VirtualQueryEx")

	// DLL injection / unload.
	ProcVirtualAllocEx      = NewProc("kernel32.dll", "VirtualAllocEx")
	ProcVirtualFreeEx       = NewProc("kernel32.dll", "VirtualFreeEx")
	ProcWriteProcessMemory  = NewProc("kernel32.dll", "WriteProcessMemory")
	ProcCreateRemoteThread  = NewProc("kernel32.dll", "CreateRemoteThread")
	ProcGetExitCodeThread   = NewProc("kernel32.dll", "GetExitCodeThread")
)
