//go:build windows

package winapi

// psapi.dll procedures.
var (
	ProcEnumDeviceDrivers        = NewProc("psapi.dll", "EnumDeviceDrivers")
	ProcGetDeviceDriverFileNameW = NewProc("psapi.dll", "GetDeviceDriverFileNameW")
	ProcGetDeviceDriverBaseNameW = NewProc("psapi.dll", "GetDeviceDriverBaseNameW")
	ProcGetProcessMemoryInfo     = NewProc("psapi.dll", "GetProcessMemoryInfo")
	ProcGetPerformanceInfo       = NewProc("psapi.dll", "GetPerformanceInfo")
)
