//go:build windows

package winapi

// ntdll.dll procedures.
var (
	ProcNtQueryObject             = NewProc("ntdll.dll", "NtQueryObject", ConvNTSTATUS)
	ProcNtDuplicateObject         = NewProc("ntdll.dll", "NtDuplicateObject", ConvNTSTATUS)
	ProcNtQueryInformationProcess = NewProc("ntdll.dll", "NtQueryInformationProcess", ConvNTSTATUS)
	ProcNtReadVirtualMemory       = NewProc("ntdll.dll", "NtReadVirtualMemory", ConvNTSTATUS)
	ProcNtSuspendProcess          = NewProc("ntdll.dll", "NtSuspendProcess", ConvNTSTATUS)
	ProcNtResumeProcess           = NewProc("ntdll.dll", "NtResumeProcess", ConvNTSTATUS)
	ProcNtQuerySystemInformation  = NewProc("ntdll.dll", "NtQuerySystemInformation", ConvNTSTATUS)
	ProcNtQueryDirectoryObject    = NewProc("ntdll.dll", "NtQueryDirectoryObject", ConvNTSTATUS)
	ProcNtOpenDirectoryObject     = NewProc("ntdll.dll", "NtOpenDirectoryObject", ConvNTSTATUS)
	ProcRtlGetVersion             = NewProc("ntdll.dll", "RtlGetVersion", ConvNTSTATUS)
	ProcRtlGetNtVersionNumbers    = NewProc("ntdll.dll", "RtlGetNtVersionNumbers")
	ProcRtlAdjustPrivilege        = NewProc("ntdll.dll", "RtlAdjustPrivilege", ConvNTSTATUS)
	ProcNtClose                   = NewProc("ntdll.dll", "NtClose", ConvNTSTATUS)
)
