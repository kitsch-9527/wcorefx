//go:build windows

package winapi

// ntdll.dll procedures.
var (
	ProcNtQueryObject            = NewProc("ntdll.dll", "NtQueryObject", ConvNTSTATUS)
	ProcNtReadVirtualMemory      = NewProc("ntdll.dll", "NtReadVirtualMemory", ConvNTSTATUS)
	ProcNtQueryVirtualMemory     = NewProc("ntdll.dll", "NtQueryVirtualMemory", ConvNTSTATUS)
	ProcNtSuspendProcess         = NewProc("ntdll.dll", "NtSuspendProcess", ConvNTSTATUS)
	ProcNtResumeProcess          = NewProc("ntdll.dll", "NtResumeProcess", ConvNTSTATUS)
	ProcNtQuerySystemInformation = NewProc("ntdll.dll", "NtQuerySystemInformation", ConvNTSTATUS)
	ProcNtQueryDirectoryObject   = NewProc("ntdll.dll", "NtQueryDirectoryObject", ConvNTSTATUS)
	ProcNtOpenDirectoryObject    = NewProc("ntdll.dll", "NtOpenDirectoryObject", ConvNTSTATUS)
)
