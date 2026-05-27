# Package Hierarchy Guide

`wcorefx` organises Windows system utility code into a tiered package structure. The primary split separates **safe process introspection** from **potentially AV-triggering** capabilities.

## Package Map

```
wcorefx/
├── ps/                          ← Safe process introspection
│   ├── process.go               Process listing, command line
│   ├── env.go, cwd.go           Environment, working directory (reads PEB)
│   ├── cpu.go, io.go            CPU / IO counters
│   ├── priority.go, threads.go  Priority, thread enumeration
│   ├── openfiles.go             Open file handles
│   ├── exists.go                Process existence check
│   ├── wow64.go, pebutil.go     WOW64 detection, PEB utilities
│   ├── peb_64bit.go, peb_32bit.go  PEB reading (uses NtReadVirtualMemory)
│   ├── kernel32.go, ntdll.go    Win32 helper wrappers
│   ├── psapi.go, user32.go      Additional API wrappers
│   └── types.go                 Shared types
│
├── ps/memscan/                  ← Memory scanning (medium risk)
│   ├── memscan.go               ScanRegions, ReadRegion, ReadProcessMemory
│   ├── anomaly.go               ProcessScanner — permission audit, shellcode detection
│   ├── memscan_test.go
│   └── anomaly_test.go
│
├── ps/inject/                   ← DLL injection (high risk)
│   ├── inject.go                InjectDLL, UnloadDLL
│   └── inject_test.go
│
└── internal/winapi/             ← Win32 proc declarations
    ├── kernel32_procs.go        Safe procs only
    ├── kernel32_mem_procs.go    VirtualQueryEx
    ├── kernel32_inject_procs.go VirtualAllocEx, CreateRemoteThread, etc.
    ├── ntdll_procs.go           All ntdll procs (NtReadVirtualMemory included)
    ├── advapi32_procs.go, ...
    └── proc.go                  NewProc, Proc type
```

## Risk Tier Quick Reference

| Tier | Package | APIs | AV Likelihood |
|------|---------|------|---------------|
| Safe | `ps` | Process list, PEB read, CPU/IO, threads, handles, priority | Very low |
| Medium | `ps/memscan` | `VirtualQueryEx`, `NtReadVirtualMemory` | Low (no injection triad) |
| High | `ps/inject` | `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` | High — expect AV flags |

## Build & Test Guidance

```bash
# Safe — process introspection only, lowest AV risk
go test ./ps
go build ./ps

# Memory scan — includes VirtualQueryEx + NtReadVirtualMemory
go test ./ps/memscan
go build ./ps/memscan

# DLL injection — includes CreateRemoteThread + injection triad
go test ./ps/inject
go build ./ps/inject

# All packages (AV may flag inject test binaries)
go test ./ps/...
```

## When to Import Which Package

| Need | Import Path |
|------|-------------|
| Process listing, environment, command line | `github.com/kitsch-9527/wcorefx/ps` |
| Memory region scanning, shellcode detection | `github.com/kitsch-9527/wcorefx/ps/memscan` |
| DLL injection / unloading | `github.com/kitsch-9527/wcorefx/ps/inject` |

## Design Rationale

**Why sub-packages instead of build tags?** Go's build system compiles only the packages you explicitly import or test. By isolating AV-triggering code into `ps/inject` and `ps/memscan`, the safe `ps` package never links those symbols. No `-tags` flags needed.

**Why `internal/winapi` procs are separated by file?** Separating procs by risk tier (`kernel32_procs.go` vs `kernel32_inject_procs.go`) gives Go's linker clearer dead-code-elimination boundaries. A sub-package that only needs `ProcVirtualQueryEx` won't pull `ProcCreateRemoteThread` into the final binary.

**Why `peb_64bit.go` stays in `ps`?** It uses `NtReadVirtualMemory` for PEB reading, but `NtReadVirtualMemory` alone does not trigger AV signatures. Moving it would break core process-information functions (command line, environment).
