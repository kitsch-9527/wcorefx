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
	ProcGetActiveProcessorCount          = NewProc("kernel32.dll", "GetActiveProcessorCount")
	ProcIsWow64Process                   = NewProc("kernel32.dll", "IsWow64Process")
)
