# Sub-package Isolation for AV False-Positive Mitigation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate AV false positives on compiled test binaries (`Backdoor/Meterpreter.ax`) by isolating AV-triggering API usage into separate sub-packages, so `go test ./ps` no longer links `CreateRemoteThread` / `VirtualAllocEx` / `WriteProcessMemory`.

**Root Cause:** `ps/inject.go` (DLL injection API trio) and `ps/memscan.go` (memory scanner) share `package ps` with process-info code. `go test ./ps` compiles all `_test.go` files and all source `.go` files in the package, pulling every Win32 proc into the test binary's `.rdata` (plaintext API strings) and `.data` (resolved proc addresses). Windows Defender signature `Backdoor/Meterpreter.ax` matches the `CreateRemoteThread` + `VirtualAllocEx` + `WriteProcessMemory` combination.

**Strategy:** Move each AV-triggering module into its own Go sub-package. Go's toolchain naturally excludes sub-packages from parent-package test compilation. No build tags needed.

**Tech Stack:** Go 1.20+, Windows x86/x64.

---

## Scope

Restructure `ps/` package hierarchy. Reorganize `internal/winapi/` proc declarations. No behavioural changes, no API signature changes (exported types/functions keep their names).

## Decisions Recorded

| Decision | Choice |
|----------|--------|
| Isolation mechanism | Sub-package (not build tags) — Go convention, zero configuration |
| `internal/winapi` split | Separate file per risk tier (inject/memscan/safe) so linker DCE has clean boundaries |
| Inject module | `ps/inject/` — full sub-package |
| Memory scan module | `ps/memscan/` — full sub-package, includes anomaly detection |
| PEB reader | Stays in `ps/` — uses `NtReadVirtualMemory` only, which alone doesn't trigger the signature |
| Exported type migration | `MemoryRegion`, `Protect` move to `ps/memscan`; caller must qualify |
| Anomaly types | `Severity`, `ScannerOption`, `ProcessScanner`, `PermissionIssue`, `ShellcodeInfo` move to `ps/memscan` |

---

## Task List

### Task 1: Split `internal/winapi` proc declarations

Create risk-tier-separated files so the linker can eliminate unused proc vars at the symbol level.

**`internal/winapi/kernel32_procs.go`** — keep only safe procs:

```go
var (
    ProcGetSystemTimes                   = NewProc("kernel32.dll", "GetSystemTimes")
    ProcGetNativeSystemInfo              = NewProc("kernel32.dll", "GetNativeSystemInfo")
    ProcGetTickCount64                   = NewProc("kernel32.dll", "GetTickCount64")
    ProcGlobalMemoryStatusEx             = NewProc("kernel32.dll", "GlobalMemoryStatusEx")
    ProcGetSystemDefaultLocaleName       = NewProc("kernel32.dll", "GetSystemDefaultLocaleName")
    ProcGetLogicalProcessorInformationEx = NewProc("kernel32.dll", "GetLogicalProcessorInformationEx")
    ProcGetProcessHandleCount            = NewProc("kernel32.dll", "GetProcessHandleCount")
    ProcGetProcessIoCounters             = NewProc("kernel32.dll", "GetProcessIoCounters")
    ProcGetPriorityClass                 = NewProc("kernel32.dll", "GetPriorityClass")
    ProcGetFinalPathNameByHandleW        = NewProc("kernel32.dll", "GetFinalPathNameByHandleW")
    ProcTerminateProcess                 = NewProc("kernel32.dll", "TerminateProcess")
)
```

**`internal/winapi/kernel32_mem_procs.go`** — memory-scan procs (no build tag, separated by file):

```go
//go:build windows

package winapi

var (
    ProcVirtualQueryEx = NewProc("kernel32.dll", "VirtualQueryEx")
)
```

**`internal/winapi/kernel32_inject_procs.go`** — injection procs (no build tag, separated by file):

```go
//go:build windows

package winapi

var (
    ProcVirtualAllocEx     = NewProc("kernel32.dll", "VirtualAllocEx")
    ProcVirtualFreeEx      = NewProc("kernel32.dll", "VirtualFreeEx")
    ProcWriteProcessMemory = NewProc("kernel32.dll", "WriteProcessMemory")
    ProcCreateRemoteThread = NewProc("kernel32.dll", "CreateRemoteThread")
    ProcGetExitCodeThread  = NewProc("kernel32.dll", "GetExitCodeThread")
)
```

**`internal/winapi/ntdll_procs.go`** — keep all ntdll procs as-is (used across all tiers, `NtReadVirtualMemory` alone is low-risk).

- [ ] Create `internal/winapi/kernel32_mem_procs.go` with `ProcVirtualQueryEx`
- [ ] Create `internal/winapi/kernel32_inject_procs.go` with injection procs
- [ ] Remove injection procs from `internal/winapi/kernel32_procs.go`
- [ ] Remove `ProcVirtualQueryEx` from `internal/winapi/kernel32_procs.go`
- [ ] Verify `go build ./internal/winapi` still compiles

### Task 2: Create `ps/inject/` sub-package

- [ ] Create `ps/inject/inject.go`:
  - Copy `ps/inject.go` contents
  - Change `package ps` → `package inject`
  - Update import paths (still `internal/winapi`, no change needed)
  - `ProcModules` reference in `UnloadDLL` doc comment must change to `inject.Modules` or be clarified

- [ ] Create `ps/inject/inject_test.go`:
  - Copy `ps/inject_test.go` contents
  - Change `package ps` → `package inject`
  - Update `find32BitProcess` helper — must either duplicate or export from `ps`

  **Design decision for `find32BitProcess`:** This test helper calls `ps.List()` and `ps.Is32BitProcess`. Since `ps/inject` is a sibling package, it needs to import `ps`. Either:
  - **Option A:** Duplicate the helper in `ps/inject/inject_test.go` (simple, self-contained)
  - **Option B:** Export the helper as a test-only exported function from `ps` (`ps.export_test.go`)
  - **Recommendation:** Option A — avoid polluting the `ps` API for test-only code

- [ ] Delete `ps/inject.go`
- [ ] Delete `ps/inject_test.go`
- [ ] Verify `go test ./ps/inject` passes

### Task 3: Create `ps/memscan/` sub-package

- [ ] Create `ps/memscan/memscan.go`:
  - Copy `ps/memscan.go` contents
  - Change `package ps` → `package memscan`
  - Move `MemoryRegion`, `Protect` types and all their constants/methods

- [ ] Create `ps/memscan/memscan_test.go`:
  - Copy `ps/memscan_test.go` contents
  - Change `package ps` → `package memscan`

- [ ] Create `ps/memscan/anomaly.go`:
  - Copy `ps/anomaly.go` contents
  - Change `package ps` → `package memscan`
  - Update import paths (still `internal/winapi`, no change needed)

- [ ] Create `ps/memscan/anomaly_test.go`:
  - Copy `ps/anomaly_test.go` contents
  - Change `package ps` → `package memscan`

- [ ] Delete `ps/memscan.go`
- [ ] Delete `ps/memscan_test.go`
- [ ] Delete `ps/anomaly.go`
- [ ] Delete `ps/anomaly_test.go`
- [ ] Verify `go test ./ps/memscan` passes

### Task 4: Verify isolation

- [ ] Run `go test ./ps` and confirm all tests pass
- [ ] Run `go test ./ps/...` and confirm all tests pass
- [ ] Run `go test ./...` and confirm all tests pass
- [ ] Compile a test binary: `go test -c -o /tmp/ps.test.exe ./ps`
- [ ] Inspect the test binary for `CreateRemoteThread` string:
  ```powershell
  Select-String -Path C:\tmp\ps.test.exe -Pattern "CreateRemoteThread" -SimpleMatch
  ```
  Expected: no match.
- [ ] Inspect for `VirtualAllocEx` / `WriteProcessMemory`:
  ```powershell
  Select-String -Path C:\tmp\ps.test.exe -Pattern "VirtualAllocEx|WriteProcessMemory" -SimpleMatch
  ```
  Expected: no match.
- [ ] Confirm `NtReadVirtualMemory` still appears (PEB reader, expected and low-risk):
  ```powershell
  Select-String -Path C:\tmp\ps.test.exe -Pattern "NtReadVirtualMemory" -SimpleMatch
  ```
  Expected: match (safe).

### Task 5: Update imports in dependent code

- [ ] Search for any external `ps.ScanRegions`, `ps.ReadRegion`, `ps.ReadProcessMemory` references and update to `ps/memscan`
- [ ] Search for any external `ps.InjectDLL`, `ps.UnloadDLL` references and update to `ps/inject`
- [ ] Search for any external `ps.ProcessScanner`, `ps.NewProcessScanner`, `ps.ScannerOption`, `ps.WithIATCheck`, `ps.MemoryRegion`, `ps.Protect`, `ps.Severity`, `ps.PermissionIssue`, `ps.ShellcodeInfo` references and update to `ps/memscan`

### Task 6: Side effects of type migration

`MemoryRegion` and `Protect` were in `package ps`. After moving to `ps/memscan`:

- Code that imported `ps` and used `ps.MemoryRegion` must now import `ps/memscan` and use `memscan.MemoryRegion`
- Circular import risk: if `ps/` itself references `MemoryRegion` → impossible, already verified zero cross-references

`anomaly.go` export set — all anomaly types (`Severity`, `ScannerOption`, `ProcessScanner`, etc.) are only referenced from within `anomaly.go` itself. No cross-package references exist.

- [ ] Check `pe/imports.go` for any `ps.MemoryRegion` type usage (unlikely but verify)
- [ ] Check `internal/` for any references to moved types

---

## Risk Register

| Risk | Likelihood | Mitigation |
|------|-----------|------------|
| Go linker DCE fails to eliminate unused `var` initializers in `internal/winapi` | Low | Verify with `Select-String` on test binary. If strings persist, add `//go:build inject` / `//go:build memscan` tags to the separated winapi files so linker has package-level exclusion |
| `MemoryRegion` / `Protect` type duplication | Low | Single definition in `ps/memscan`. If `ps/` ever needs these types, extract to a shared `ps/types` sub-package |
| Performance regression from init-time DCE | None | No behavioural change, only file reorganization |
| Test helper duplication in `ps/inject` | Low | Acceptable trade-off — two lines of duplicated helper logic |
