//go:build windows

package winapi

// The declarations of the procedures that this package calls. mksyscall
// turns the comments into the wrappers of zsyscall_windows.go, which carry
// the types of their arguments and hand the pointers to the system call
// together with the call itself, so that the garbage collector keeps them
// where they are.
//
// A declaration names the DLL of the procedure unless the procedure lives in
// kernel32.dll, and gives the name of the procedure in the DLL where the two
// differ.

// kernel32.dll

//sys GetProcessIoCounters(process Handle, counters *IOCounters) (err error)
//sys GetProcessHandleCount(process Handle, count *uint32) (err error)
//sys GetConsoleProcessList(list *uint32, count uint32) (n uint32, err error)

// user32.dll

//sys GetWindowTextLength(window HWND) (n int32, err error) = user32.GetWindowTextLengthW
//sys GetWindowText(window HWND, text *uint16, maxCount int32) (n int32, err error) = user32.GetWindowTextW

// psapi.dll

//sys GetProcessMemoryInfo(process Handle, counters *ProcessMemoryCounters, size uint32) (err error) = psapi.GetProcessMemoryInfo

// dbghelp.dll

//sys MiniDumpWriteDump(process Handle, processID uint32, file Handle, dumpType uint32, exceptionParam uintptr, userStreamParam uintptr, callbackParam uintptr) (err error) = dbghelp.MiniDumpWriteDump

// ntdll.dll

//sys NtQueryObject(handle Handle, class uint32, info unsafe.Pointer, size uint32, returned *uint32) (ntstatus error) = ntdll.NtQueryObject
//sys NtReadVirtualMemory(handle Handle, base uintptr, buffer unsafe.Pointer, size uintptr, read *uintptr) (ntstatus error) = ntdll.NtReadVirtualMemory
//sys NtQueryVirtualMemory(handle Handle, base uintptr, class uint32, info unsafe.Pointer, size uintptr, returned *uintptr) (ntstatus error) = ntdll.NtQueryVirtualMemory
//sys NtSuspendProcess(handle Handle) (ntstatus error) = ntdll.NtSuspendProcess
//sys NtResumeProcess(handle Handle) (ntstatus error) = ntdll.NtResumeProcess

// kernel32.dll, the calls of the system information

//sys GetSystemTimes(idleTime *Filetime, kernelTime *Filetime, userTime *Filetime) (err error)
//sys GetNativeSystemInfo(info *SystemInfo)
//sys GlobalMemoryStatusEx(buffer *MemoryStatusEx) (err error)
//sys GetSystemWow64Directory(buffer *uint16, size uint32) (n uint32, err error) = kernel32.GetSystemWow64DirectoryW
//sys GetTickCount() (ms uint32)

// psapi.dll

//sys GetPerformanceInfo(info *PerformanceInformation, size uint32) (err error) = psapi.GetPerformanceInfo

// wtsapi32.dll

//sys WTSQuerySessionInformation(server Handle, sessionID uint32, infoClass uint32, buffer **uint16, bytesReturned *uint32) (err error) = wtsapi32.WTSQuerySessionInformationW

// advapi32.dll, the event log of Windows 2000 and later

//sys OpenEventLog(serverName *uint16, sourceName *uint16) (handle Handle, err error) = advapi32.OpenEventLogW
//sys BackupEventLog(handle Handle, backupFileName *uint16) (err error) = advapi32.BackupEventLogW
//sys CloseEventLog(handle Handle) (err error) = advapi32.CloseEventLog
