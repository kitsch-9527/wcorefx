//go:build windows

package winapi

// advapi32.dll procedures.
var (
	ProcLookupPrivilegeNameW  = NewProc("advapi32.dll", "LookupPrivilegeNameW")
	ProcCheckTokenMembership  = NewProc("advapi32.dll", "CheckTokenMembership")
	ProcOpenEventLogW         = NewProc("advapi32.dll", "OpenEventLogW")
	ProcBackupEventLogW       = NewProc("advapi32.dll", "BackupEventLogW")
	ProcCloseEventLog         = NewProc("advapi32.dll", "CloseEventLog")
	ProcOpenSCManagerW        = NewProc("advapi32.dll", "OpenSCManagerW")
	ProcCloseServiceHandle    = NewProc("advapi32.dll", "CloseServiceHandle")
	ProcEnumServicesStatusExW = NewProc("advapi32.dll", "EnumServicesStatusExW")
	ProcQueryServiceStatusEx  = NewProc("advapi32.dll", "QueryServiceStatusEx")
	ProcQueryServiceConfigW   = NewProc("advapi32.dll", "QueryServiceConfigW")
	ProcOpenServiceW          = NewProc("advapi32.dll", "OpenServiceW")
)
