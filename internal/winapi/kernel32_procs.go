//go:build windows

package winapi

// kernel32.dll procedures.
var (
	ProcGetSystemTimes                   = NewProc("kernel32.dll", "GetSystemTimes")
	ProcGetNativeSystemInfo              = NewProc("kernel32.dll", "GetNativeSystemInfo")
	ProcGetTickCount64                   = NewProc("kernel32.dll", "GetTickCount64")
	ProcGetTickCount                     = NewProc("kernel32.dll", "GetTickCount")
	ProcGlobalMemoryStatusEx             = NewProc("kernel32.dll", "GlobalMemoryStatusEx")
	ProcGetSystemDefaultLocaleName       = NewProc("kernel32.dll", "GetSystemDefaultLocaleName")
	ProcGetSystemWow64DirectoryW         = NewProc("kernel32.dll", "GetSystemWow64DirectoryW")
	ProcGetLogicalProcessorInformationEx = NewProc("kernel32.dll", "GetLogicalProcessorInformationEx")
	ProcGetProcessHandleCount            = NewProc("kernel32.dll", "GetProcessHandleCount")
	ProcGetProcessIoCounters             = NewProc("kernel32.dll", "GetProcessIoCounters")
	ProcGetFinalPathNameByHandleW        = NewProc("kernel32.dll", "GetFinalPathNameByHandleW")
	ProcQueryFullProcessImageNameW       = NewProc("kernel32.dll", "QueryFullProcessImageNameW")
	ProcGetActiveProcessorCount          = NewProc("kernel32.dll", "GetActiveProcessorCount")
	ProcGetConsoleProcessList            = NewProc("kernel32.dll", "GetConsoleProcessList")
	ProcIsWow64Process                   = NewProc("kernel32.dll", "IsWow64Process")
)
