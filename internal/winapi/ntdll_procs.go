//go:build windows

package winapi

// ntdll.dll procedures.
var (
	ProcNtQuerySystemInformation = NewProc("ntdll.dll", "NtQuerySystemInformation", ConvNTSTATUS)
	ProcNtQueryDirectoryObject   = NewProc("ntdll.dll", "NtQueryDirectoryObject", ConvNTSTATUS)
	ProcNtOpenDirectoryObject    = NewProc("ntdll.dll", "NtOpenDirectoryObject", ConvNTSTATUS)
)
