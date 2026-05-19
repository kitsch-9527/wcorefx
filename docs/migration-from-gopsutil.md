# Migration from gopsutil: Windows-Specific Features

## Overview

Migrate select Windows-only features from [gopsutil](https://github.com/shirou/gopsutil) (v4) to wcorefx,
with full 32-bit and 64-bit Windows support. All cross-platform code is excluded — wcorefx is Windows-only.

---

## Phase 0: 32/64-bit Support Infrastructure

This is the foundation every other migration depends on. Build this first.

### 0.1 Target Process Bitness Detection

**File:** `ps/wow64.go` (new)

```
//go:build windows
```

gopsutil reference: `process_windows.go` → `is32BitProcess()` (L1029-1072)

Detect whether a target process is 32-bit (WOW64) or 64-bit when running on a 64-bit host:

```go
const (
    processorArchitectureIntel = 0
    processorArchitectureArm   = 5
    processorArchitectureArm64 = 12
    processorArchitectureIa64  = 6
    processorArchitectureAmd64 = 9
)

// cache processor architecture at init
var processorArchitecture uint

func init() {
    var sInfo systemInfo
    procGetNativeSystemInfo.Call(uintptr(unsafe.Pointer(&sInfo)))
    processorArchitecture = uint(sInfo.wProcessorArchitecture)
}

// Is32BitProcess determines if the given process handle refers to a 32-bit process.
func Is32BitProcess(h windows.Handle) bool {
    switch processorArchitecture {
    case processorArchitectureIntel, processorArchitectureArm:
        return true // 32-bit host, all processes are 32-bit
    case processorArchitectureAmd64, processorArchitectureIa64, processorArchitectureArm64:
        // 64-bit host: check WOW64 flag
        var wow64 uint
        ret, _, _ := procNtQueryInformationProcess.Call(
            uintptr(h),
            uintptr(processWow64Information),
            uintptr(unsafe.Pointer(&wow64)),
            uintptr(unsafe.Sizeof(wow64)),
            0,
        )
        return int(ret) >= 0 && wow64 != 0
    default:
        return unsafe.Sizeof(processorArchitecture) == 4
    }
}
```

### 0.2 Dual PEB Structure Definitions

**File:** `ps/peb32.go` (new, 32-bit structs)
**File:** `ps/peb64.go` (new, 64-bit structs)

gopsutil reference: `process_windows.go` → L91-180

32-bit structures (used when the *target* process is 32-bit or when the *caller* is 32-bit):

```go
// processBasicInformation32 — NtQueryInformationProcess returns this for a 32-bit process
type processBasicInformation32 struct {
    Reserved1       uint32
    PebBaseAddress  uint32
    Reserved2       uint32
    Reserved3       uint32
    UniqueProcessId uint32
    Reserved4       uint32
}

// processEnvironmentBlock32
type processEnvironmentBlock32 struct {
    Reserved1         [2]uint8
    BeingDebugged     uint8
    Reserved2         uint8
    Reserved3         [2]uint32
    Ldr               uint32
    ProcessParameters uint32
}

// rtlUserProcessParameters32
type rtlUserProcessParameters32 struct {
    Reserved1                      [16]uint8
    ConsoleHandle                  uint32
    ConsoleFlags                   uint32
    StdInputHandle                 uint32
    StdOutputHandle                uint32
    StdErrorHandle                 uint32
    CurrentDirectoryPathNameLength uint16
    _                              uint16
    CurrentDirectoryPathAddress    uint32
    CurrentDirectoryHandle         uint32
    DllPathNameLength              uint16
    _                              uint16
    DllPathAddress                 uint32
    ImagePathNameLength            uint16
    _                              uint16
    ImagePathAddress               uint32
    CommandLineLength              uint16
    _                              uint16
    CommandLineAddress             uint32
    EnvironmentAddress             uint32
}
```

64-bit structures (used when both caller and target are 64-bit):

```go
type processBasicInformation64 struct {
    Reserved1       uint64
    PebBaseAddress  uint64
    Reserved2       uint64
    Reserved3       uint64
    UniqueProcessId uint64
    Reserved4       uint64
}

type rtlUserProcessParameters64 struct {
    Reserved1                      [16]uint8
    ConsoleHandle                  uint64
    ConsoleFlags                   uint64
    StdInputHandle                 uint64
    StdOutputHandle                uint64
    StdErrorHandle                 uint64
    CurrentDirectoryPathNameLength uint16
    _                              uint16
    _                              uint32
    CurrentDirectoryPathAddress    uint64
    CurrentDirectoryHandle         uint64
    DllPathNameLength              uint16
    _                              uint16
    _                              uint32
    DllPathAddress                 uint64
    ImagePathNameLength            uint16
    _                              uint16
    _                              uint32
    ImagePathAddress               uint64
    CommandLineLength              uint16
    _                              uint16
    _                              uint32
    CommandLineAddress             uint64
    EnvironmentAddress             uint64
}
```

Note: On 64-bit x86, `PROCESS_MEMORY_COUNTERS` has `SIZE_T` fields which match `uintptr`
(both 8 bytes on amd64, 4 bytes on 386). The existing `processMemoryCounters` struct in
`ps/psapi.go` using `uintptr` is correct for all targets. No split needed for this struct.

### 0.3 Build-Tag Split Files for PEB Querying and Process Memory Reads

**File:** `ps/peb_32bit.go` — `//go:build (windows && 386) || (windows && arm)`
**File:** `ps/peb_64bit.go` — `//go:build (windows && amd64) || (windows && arm64)`

gopsutil reference: `process_windows_32bit.go`, `process_windows_64bit.go`

```go
// ps/peb_32bit.go — 32-bit compiled binary

func queryPebAddress(procHandle syscall.Handle, is32BitTarget bool) (uint64, error) {
    if is32BitTarget {
        var info processBasicInformation32
        ret, _, _ := procNtQueryInformationProcess.Call(
            uintptr(procHandle), uintptr(processBasicInformation),
            uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)), 0)
        if status := windows.NTStatus(ret); status == windows.STATUS_SUCCESS {
            return uint64(info.PebBaseAddress), nil
        }
        return 0, windows.NTStatus(ret)
    }
    // 32-bit binary reading a 64-bit process — use WOW64 thunk
    if procNtWow64QueryInformationProcess64.Find() != nil {
        return 0, errors.New("WOW64 thunk not available")
    }
    var info processBasicInformation64
    ret, _, _ := procNtWow64QueryInformationProcess64.Call(
        uintptr(procHandle), uintptr(processBasicInformation),
        uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)), 0)
    if status := windows.NTStatus(ret); status == windows.STATUS_SUCCESS {
        return info.PebBaseAddress, nil
    }
    return 0, windows.NTStatus(ret)
}

func readProcessMemory(h syscall.Handle, is32BitTarget bool, address uint64, size uint) []byte {
    if is32BitTarget {
        var read uint
        buffer := make([]byte, size)
        ret, _, _ := procNtReadVirtualMemory.Call(
            uintptr(h), uintptr(address), uintptr(unsafe.Pointer(&buffer[0])),
            uintptr(size), uintptr(unsafe.Pointer(&read)))
        if int(ret) >= 0 && read > 0 {
            return buffer[:read]
        }
    } else if procNtWow64ReadVirtualMemory64.Find() == nil {
        var read uint64
        buffer := make([]byte, size)
        ret, _, _ := procNtWow64ReadVirtualMemory64.Call(
            uintptr(h),
            uintptr(address&0xFFFFFFFF), uintptr(address>>32),
            uintptr(unsafe.Pointer(&buffer[0])),
            uintptr(size), 0,
            uintptr(unsafe.Pointer(&read)))
        if int(ret) >= 0 && read > 0 {
            return buffer[:uint(read)]
        }
    }
    return nil
}
```

```go
// ps/peb_64bit.go — 64-bit compiled binary

func queryPebAddress(procHandle syscall.Handle, is32BitTarget bool) (uint64, error) {
    if is32BitTarget {
        var wow64 uint
        ret, _, _ := procNtQueryInformationProcess.Call(
            uintptr(procHandle), uintptr(processWow64Information),
            uintptr(unsafe.Pointer(&wow64)), uintptr(unsafe.Sizeof(wow64)), 0)
        if status := windows.NTStatus(ret); status == windows.STATUS_SUCCESS {
            return uint64(wow64), nil
        }
        return 0, windows.NTStatus(ret)
    }
    var info processBasicInformation64
    ret, _, _ := procNtQueryInformationProcess.Call(
        uintptr(procHandle), uintptr(processBasicInformation),
        uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)), 0)
    if status := windows.NTStatus(ret); status == windows.STATUS_SUCCESS {
        return info.PebBaseAddress, nil
    }
    return 0, windows.NTStatus(ret)
}

func readProcessMemory(h syscall.Handle, _ bool, address uint64, size uint) []byte {
    var read uint
    buffer := make([]byte, size)
    ret, _, _ := procNtReadVirtualMemory.Call(
        uintptr(h), uintptr(address), uintptr(unsafe.Pointer(&buffer[0])),
        uintptr(size), uintptr(unsafe.Pointer(&read)))
    if int(ret) >= 0 && read > 0 {
        return buffer[:read]
    }
    return nil
}
```

### 0.4 API Proc Declarations

**File:** `ps/ntdll.go` — add:

```go
var (
    procNtQueryInformationProcess          = winapi.NewProc("ntdll.dll", "NtQueryInformationProcess", winapi.ConvNTSTATUS)
    procNtReadVirtualMemory                = winapi.NewProc("ntdll.dll", "NtReadVirtualMemory", winapi.ConvNTSTATUS)
    procNtWow64QueryInformationProcess64   = winapi.NewProc("ntdll.dll", "NtWow64QueryInformationProcess64", winapi.ConvNTSTATUS)
    procNtWow64ReadVirtualMemory64         = winapi.NewProc("ntdll.dll", "NtWow64ReadVirtualMemory64", winapi.ConvNTSTATUS)
)

const (
    processBasicInformation = 0
    processWow64Information = 26
)
```

**File:** `ps/kernel32.go` — add:

```go
var (
    procGetNativeSystemInfo        = winapi.NewProc("kernel32.dll", "GetNativeSystemInfo")
    procGetProcessIoCounters       = winapi.NewProc("kernel32.dll", "GetProcessIoCounters")
    procGetPriorityClass           = winapi.NewProc("kernel32.dll", "GetPriorityClass")
    procNtSuspendProcess           = winapi.NewProc("ntdll.dll", "NtSuspendProcess")
    procNtResumeProcess            = winapi.NewProc("ntdll.dll", "NtResumeProcess")
)
```

---

## Phase 1: Process Feature Enhancements (High Value)

### 1.1 CommandLine — Full 32/64-bit Aware

**File:** `ps/process.go` → rewrite `CommandLine()`

Current implementation uses `golang.org/x/sys/windows`'s PEB/RTL_USER_PROCESS_PARAMETERS
which are 64-bit only. Replace with architecture-aware code:

```go
func CommandLine(pid uint32) (string, error) {
    h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
    if err != nil {
        return "", fmt.Errorf("OpenProcess failed: %w", err)
    }
    defer windows.CloseHandle(h)

    is32 := Is32BitProcess(h)
    if is32 {
        return getCommandLine32(h)
    }
    return getCommandLine64(h)
}

func getCommandLine32(h windows.Handle) (string, error) {
    params, err := getUserProcessParams32(h)
    if err != nil {
        return "", err
    }
    if params.CommandLineLength == 0 {
        return "", nil
    }
    buf := readProcessMemory(syscall.Handle(h), true,
        uint64(params.CommandLineAddress), uint(params.CommandLineLength))
    if len(buf) != int(params.CommandLineLength) {
        return "", errors.New("cannot read command line")
    }
    return convertUTF16ToString(buf), nil
}

func getCommandLine64(h windows.Handle) (string, error) {
    params, err := getUserProcessParams64(h)
    if err != nil {
        return "", err
    }
    if params.CommandLineLength == 0 {
        return "", nil
    }
    buf := readProcessMemory(syscall.Handle(h), false,
        params.CommandLineAddress, uint(params.CommandLineLength))
    if len(buf) != int(params.CommandLineLength) {
        return "", errors.New("cannot read command line")
    }
    return convertUTF16ToString(buf), nil
}
```

### 1.2 Environment Variables via PEB

**File:** `ps/env.go` (new)

gopsutil reference: `process_windows.go` → `getProcessEnvironmentVariables()` (L1074-1140)

```go
func Environment(pid uint32) ([]string, error) {
    h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
    if err != nil {
        if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
            return nil, nil // silent skip for protected processes
        }
        return nil, err
    }
    defer windows.CloseHandle(h)

    is32 := Is32BitProcess(h)
    var envAddr uint64

    if is32 {
        params, err := getUserProcessParams32(h)
        if err != nil {
            return nil, err
        }
        envAddr = uint64(params.EnvironmentAddress)
    } else {
        params, err := getUserProcessParams64(h)
        if err != nil {
            return nil, err
        }
        envAddr = params.EnvironmentAddress
    }

    return readEnvironmentBlock(h, is32, envAddr)
}
```

Implementation notes:
- Uses a `processReader` type implementing `io.Reader` that calls `readProcessMemory` to lazily page in environment block data.
- Splits on double-null UTF-16 terminator.
- Context support for cancellation on large blocks.

### 1.3 Current Working Directory via PEB

**File:** `ps/cwd.go` (new)

gopsutil reference: `process_windows.go` → `CwdWithContext()` (L415-457)

Follows the same pattern as CommandLine: detect bitness, read `CurrentDirectoryPathAddress` from the appropriate RTL_USER_PROCESS_PARAMETERS struct.

### 1.4 Process CPU Times

**File:** `ps/cpu.go` (new)

```go
type ProcessCPUTimes struct {
    CreateTime windows.Filetime
    ExitTime   windows.Filetime
    KernelTime windows.Filetime
    UserTime   windows.Filetime
}

func CPUTimes(pid uint32) (*ProcessCPUTimes, error) {
    h, err := openWithMinimalAccess(pid)
    if err != nil {
        return nil, err
    }
    defer windows.CloseHandle(h)

    var times ProcessCPUTimes
    err = windows.GetProcessTimes(h, &times.CreateTime, &times.ExitTime, &times.KernelTime, &times.UserTime)
    if err != nil {
        return nil, fmt.Errorf("GetProcessTimes failed: %w", err)
    }
    return &times, nil
}

// CPUTimesToSeconds converts FILETIME user/kernel times to seconds.
func CPUTimesToSeconds(ft *windows.Filetime) float64 {
    // FILETIME is 100-ns intervals since 1601-01-01
    // Convert to seconds: value / 1e7
    return float64(uint64(ft.HighDateTime)<<32|uint64(ft.LowDateTime)) / 1e7
}
```

### 1.5 Process I/O Counters

**File:** `ps/io.go` (new)

gopsutil reference: `process_windows.go` → `IOCountersWithContext()`, `ioCounters` type (L547-566, L82-89)

```go
type ProcessIOCounters struct {
    ReadOperationCount  uint64
    WriteOperationCount uint64
    OtherOperationCount uint64
    ReadTransferCount   uint64
    WriteTransferCount  uint64
    OtherTransferCount  uint64
}

func IOCounters(pid uint32) (*ProcessIOCounters, error) {
    h, err := openWithMinimalAccess(pid)
    if err != nil {
        return nil, err
    }
    defer windows.CloseHandle(h)

    var counters ProcessIOCounters
    ret, _, err := procGetProcessIoCounters.Call(
        uintptr(h), uintptr(unsafe.Pointer(&counters)))
    if ret == 0 {
        return nil, err
    }
    return &counters, nil
}
```

### 1.6 Suspend / Resume

**File:** `ps/control.go` (new)

gopsutil reference: `process_windows.go` → L805-835

```go
func Suspend(pid uint32) error {
    h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
    if err != nil {
        return err
    }
    defer windows.CloseHandle(h)

    r1, _, _ := procNtSuspendProcess.Call(uintptr(h))
    if r1 != 0 {
        return fmt.Errorf("NtSuspendProcess failed: NtStatus=0x%08X", r1)
    }
    return nil
}

func Resume(pid uint32) error {
    h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
    if err != nil {
        return err
    }
    defer windows.CloseHandle(h)

    r1, _, _ := procNtResumeProcess.Call(uintptr(h))
    if r1 != 0 {
        return fmt.Errorf("NtResumeProcess failed: NtStatus=0x%08X", r1)
    }
    return nil
}
```

### 1.7 Process Priority / Nice

**File:** `ps/priority.go` (new)

gopsutil reference: `process_windows.go` → L506-533

```go
var priorityClassMap = map[uint32]int32{
    0x00008000: 10, // ABOVE_NORMAL_PRIORITY_CLASS
    0x00004000: 6,  // BELOW_NORMAL_PRIORITY_CLASS
    0x00000080: 13, // HIGH_PRIORITY_CLASS
    0x00000040: 4,  // IDLE_PRIORITY_CLASS
    0x00000020: 8,  // NORMAL_PRIORITY_CLASS
    0x00000100: 24, // REALTIME_PRIORITY_CLASS
}

func Priority(pid uint32) (int32, error) {
    h, err := openWithMinimalAccess(pid)
    if err != nil {
        return 0, err
    }
    defer windows.CloseHandle(h)

    ret, _, err := procGetPriorityClass.Call(uintptr(h))
    if ret == 0 {
        return 0, err
    }
    pri, ok := priorityClassMap[uint32(ret)]
    if !ok {
        return 0, fmt.Errorf("unknown priority class 0x%X", ret)
    }
    return pri, nil
}
```

### 1.8 Open Files Enumeration

**File:** `ps/openfiles.go` (new)

gopsutil reference: `process_windows.go` → L694-787

Uses `NtQuerySystemInformation` with `SystemExtendedHandleInformationClass` to enumerate all handles, filters by PID, duplicates each handle, checks `GetFileType` for `FILE_TYPE_DISK`, and retrieves the path via `GetFinalPathNameByHandle`.

Complexity: moderate. The gopsutil implementation uses a goroutine with 100ms timeout per handle to avoid hangs on slow paths. This should be preserved.

### 1.9 PidExists Enhancement

**File:** `ps/process.go` → add `Exists()`

gopsutil reference: `process_windows.go` → L269-303

Current `IsTerminated()` checks `WaitForSingleObject`. Add `Exists()` that handles the pid%4!=0 edge case (pid 0 is special, OpenProcess succeeds on non-existing PIDs when pid%4==0).

```go
func Exists(pid uint32) (bool, error) {
    if pid == 0 {
        return true, nil // System Idle Process
    }
    if pid%4 != 0 {
        // OpenProcess lies about non-existing PIDs when pid%4 != 0
        // https://devblogs.microsoft.com/oldnewthing/20080606-00/?p=22043
        pids, err := ListPIDs()
        if err != nil {
            return false, err
        }
        for _, p := range pids {
            if p == pid {
                return true, nil
            }
        }
        return false, nil
    }
    h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
    if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
        return true, nil
    }
    if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
        return false, nil
    }
    if err != nil {
        return false, err
    }
    defer windows.CloseHandle(h)
    event, err := windows.WaitForSingleObject(h, 0)
    return event == windows.WAIT_TIMEOUT, err
}
```

### 1.10 Helper Functions

**File:** `ps/pebutil.go` (new) — shared helpers used by CommandLine, Environment, CWD:

```go
func getUserProcessParams32(h windows.Handle) (*rtlUserProcessParameters32, error) {
    pebAddr, err := queryPebAddress(syscall.Handle(h), true)
    // ... read PEB32, then read RTL_USER_PROCESS_PARAMETERS32 from ProcessParameters
}

func getUserProcessParams64(h windows.Handle) (*rtlUserProcessParameters64, error) {
    pebAddr, err := queryPebAddress(syscall.Handle(h), false)
    // ... read PEB64, then read RTL_USER_PROCESS_PARAMETERS64 from ProcessParameters
}

func convertUTF16ToString(src []byte) string {
    // byte → uint16 → string
}
```

---

## Phase 2: System Monitoring (Medium Value)

### 2.1 CPU Times (Total)

**File:** `os/cpu.go` (new)

gopsutil reference: `cpu/cpu_windows.go` → `TimesWithContext()`

Uses `GetSystemTimes` (kernel32) to get total idle/kernel/user time for the system.

```go
type CPUTimes struct {
    User   float64 // seconds
    System float64 // seconds
    Idle   float64 // seconds
}

func TotalCPUTimes() (*CPUTimes, error) {
    var idleTime, kernelTime, userTime windows.Filetime
    r, _, err := procGetSystemTimes.Call(
        uintptr(unsafe.Pointer(&idleTime)),
        uintptr(unsafe.Pointer(&kernelTime)),
        uintptr(unsafe.Pointer(&userTime)))
    if r == 0 {
        return nil, err
    }
    // FILETIME → seconds conversion
    lot := 0.0000001
    hit := lot * 4294967296.0
    idle := hit*float64(idleTime.HighDateTime) + lot*float64(idleTime.LowDateTime)
    user := hit*float64(userTime.HighDateTime) + lot*float64(userTime.LowDateTime)
    kernel := hit*float64(kernelTime.HighDateTime) + lot*float64(kernelTime.LowDateTime)

    return &CPUTimes{
        User:   user,
        System: kernel - idle,
        Idle:   idle,
    }, nil
}
```

### 2.2 Memory Information

**File:** `os/mem.go` (new)

gopsutil reference: `mem/mem_windows.go` + `mem/ex_windows.go`

```go
type MemoryStatus struct {
    TotalPhys     uint64
    AvailPhys     uint64
    UsedPercent   float64
    TotalPageFile uint64
    AvailPageFile uint64
    TotalVirtual  uint64
    AvailVirtual  uint64
    CommitLimit   uint64
    CommitTotal   uint64
}

func MemoryStatus() (*MemoryStatus, error) {
    // 1. GlobalMemoryStatusEx for phys/virtual/page file totals
    // 2. GetPerformanceInfo for commit limit/total
}
```

### 2.3 Disk Usage

**File:** `fs/disk.go` (new)

gopsutil reference: `disk/disk_windows.go`

- `DiskUsage(path)` — GetDiskFreeSpaceExW → Total/Free/Used/UsedPercent
- `DiskPartitions()` — GetLogicalDriveStringsW + FindFirstVolumeW for mounted folders
- `DiskIOCounters()` — CreateFile + IOCTL_DISK_PERFORMANCE

### 2.4 Network I/O Counters

**File:** `netapi/iocounters.go` (new)

gopsutil reference: `net/net_windows.go` → `IOCountersWithContext()`

Uses `GetIfEntry2` (iphlpapi.dll) to retrieve per-interface byte/packet/error/drop counters.

```go
type NetIOCounters struct {
    Name        string
    BytesSent   uint64
    BytesRecv   uint64
    PacketsSent uint64
    PacketsRecv uint64
    ErrorsIn    uint64
    ErrorsOut   uint64
    DropsIn     uint64
    DropsOut    uint64
}

func NetIOCounters() ([]NetIOCounters, error) {
    // enumerate net.Interfaces(), call GetIfEntry2 per interface
}
```

### 2.5 TCP/UDP Connection Enumeration

**File:** `netapi/connections.go` (new)

gopsutil reference: `net/net_windows.go` → `getTCPConnections()`, `getUDPConnections()`

Uses `GetExtendedTcpTable` / `GetExtendedUdpTable` (iphlpapi.dll) to enumerate connections with owning PID.

```go
type ConnectionInfo struct {
    PID     int32
    Local   string // IP:Port
    Remote  string // IP:Port
    Status  string // TCP state
    Family  uint32 // AF_INET / AF_INET6
    Type    uint32 // SOCK_STREAM / SOCK_DGRAM
}

func TCPConnections() ([]ConnectionInfo, error)
func UDPConnections() ([]ConnectionInfo, error)
```

Includes TCP state mapping, IPv4/IPv6 address formatting.

### 2.6 Host/OS Information

**File:** `os/host.go` (new)

gopsutil reference: `host/host_windows.go`

```go
type HostInfo struct {
    Platform       string // "Microsoft Windows 11 Pro"
    PlatformFamily string // "Standalone Workstation"
    PlatformVer    string // "10.0.22631.xxxx Build 22631.xxxx"
    DisplayVersion string // "23H2"
    KernelArch     string // "x86_64"
    HostID         string // MachineGuid
    Uptime         uint64 // seconds
    BootTime       uint64 // unix timestamp
}
```

Implementation notes:
- OS version: `RtlGetVersion` (bypasses GetVersionEx manifest lies)
- Product name: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName`
- Windows 11 detection: build number ≥ 22000
- MachineGuid: `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
- Registry reads must use `KEY_WOW64_64KEY` and raw `RegOpenKeyEx`/`RegQueryValueEx` (not `golang.org/x/sys/windows/registry`) for 32-bit compatibility (gopsutil issue #312)
- Uptime: `GetTickCount64`, fallback to `GetTickCount` with 49.7-day wrap limit
- Boot time: uptime subtracted from current time, cached with `atomic.Load/StoreUint64`

### 2.7 CPU Info

**File:** `os/cpuinfo.go` (new)

gopsutil reference: `cpu/cpu_windows.go` → `InfoWithContext()`, `CountsWithContext()`

- CPU counts: `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)` for logical, `GetLogicalProcessorInformationEx(RelationProcessorCore)` for physical
- >64 logical CPUs: `GetLogicalProcessorInformationEx` parses `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` with group affinities and `NtQuerySystemInformationEx` iterates processor groups
- CPU info: registry `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, SMBIOS for family/processor ID, `CallNtPowerInformation` for MHz
- Kernel arch: `GetNativeSystemInfo` → `wProcessorArchitecture` mapping

---

## File Structure Summary

After all migrations, the `ps/` package:

```
ps/
├── kernel32.go         # existing + new API procs
├── ntdll.go            # existing + NtWow64* procs
├── psapi.go            # existing (processMemoryCounters)
├── user32.go           # existing
├── process.go          # existing - clean up CommandLine, add Exists, ListPIDs
├── threads.go          # existing
├── wow64.go            # NEW: Is32BitProcess, processor architecture cache
├── peb32.go            # NEW: 32-bit PEB structs
├── peb64.go            # NEW: 64-bit PEB structs
├── peb_32bit.go        # NEW: queryPebAddress/readProcessMemory for 32-bit build
├── peb_64bit.go        # NEW: queryPebAddress/readProcessMemory for 64-bit build
├── pebutil.go          # NEW: getUserProcessParams32/64, convertUTF16ToString
├── env.go              # NEW: Environment(pid)
├── cwd.go              # NEW: Cwd(pid)
├── cpu.go              # NEW: CPUTimes(pid)
├── io.go               # NEW: IOCounters(pid)
├── control.go          # NEW: Suspend(pid), Resume(pid)
├── priority.go         # NEW: Priority(pid)
├── openfiles.go        # NEW: OpenFiles(pid)
└── process_test.go     # existing
```

New packages:

```
os/
├── os.go               # existing
├── kernel32.go         # existing
├── path.go             # existing
├── user32.go           # existing
├── wtsapi32.go         # existing
├── cpu.go              # NEW: TotalCPUTimes()
├── cpuinfo.go          # NEW: CPUInfo, CPUCounts, KernelArch
├── mem.go              # NEW: MemoryStatus()
└── host.go             # NEW: HostInfo, Uptime, BootTime, Platform

fs/
├── file.go             # existing
├── file_test.go        # existing
└── disk.go             # NEW: DiskUsage, DiskPartitions, DiskIOCounters

netapi/
├── fwpuclnt.go         # existing (WFP)
├── iphlpapi.go         # existing
├── network.go          # existing
├── network_test.go     # existing
├── wfp_session.go      # existing
├── iocounters.go       # NEW: NetIOCounters
└── connections.go      # NEW: TCPConnections, UDPConnections
```

---

## Migration Order

```
Phase 0: 32/64-bit foundation
  └─→ Phase 1.1: CommandLine (rewrite existing)
     ├─→ 1.2: Environment (new)
     ├─→ 1.3: CWD (new)
     ├─→ 1.4: CPUTimes (new)
     ├─→ 1.5: IOCounters (new)
     ├─→ 1.6: Suspend/Resume (new)
     ├─→ 1.7: Priority (new)
     ├─→ 1.8: OpenFiles (new)
     ├─→ 1.9: PidExists (new)
     └─→ Phase 2 (system monitoring) — independent, any order:
        ├─→ 2.1: TotalCPUTimes (os/cpu.go)
        ├─→ 2.2: MemoryStatus (os/mem.go)
        ├─→ 2.3: DiskUsage/Partitions/IOCounters (fs/disk.go)
        ├─→ 2.4: NetIOCounters (netapi/iocounters.go)
        ├─→ 2.5: TCP/UDP Connections (netapi/connections.go)
        ├─→ 2.6: HostInfo (os/host.go)
        └─→ 2.7: CPUInfo/Counts (os/cpuinfo.go)
```

Phase 0 must complete before any Phase 1 item starts. Phase 2 has no dependency on Phase 0
(32-bit handling is only needed for PEB-based features in Phase 1).
