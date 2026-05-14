# Interface Refactoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Fix all interface inconsistencies identified in the code audit: `io.Closer` compliance, `wmi.Close()` error return, `os` winapi.Proc migration, error wrapping, COM robustness, and package organization.

**Architecture:** Each task is an isolated mechanical refactoring — no behavioral changes, tests unchanged.

**Tech Stack:** Go 1.20, windows/sys, winapi.Proc wrapper.

---

### Task 1: P0-1 — wmi.Session.Close() return error

**Files:**
- Modify: `wmi/wmi.go:71-81`
- Verify: `wmi/wmi_test.go` (no test changes needed — all callers use `defer s.Close()` which discards the return)

- [ ] **Change Close signature from `Close()` to `Close() error`**

```go
// Current (wmi/wmi.go:71)
func (s *Session) Close() {
    s.mu.Lock()
    defer s.mu.Unlock()
    if s.closed {
        return
    }
    s.closed = true
    if s.service != nil {
        s.service.Release()
    }
    ole.CoUninitialize()
}

// Target
func (s *Session) Close() error {
    s.mu.Lock()
    defer s.mu.Unlock()
    if s.closed {
        return nil
    }
    s.closed = true
    if s.service != nil {
        s.service.Release()
    }
    ole.CoUninitialize()
    return nil
}
```

- [ ] **Build check**

Run: `go build ./wmi/`
Expected: no errors

---

### Task 2: P0-2 — io.Closer compile-time checks

**Files:**
- Modify: `evtx/wevtapi.go`, `evtx/reader.go`, `netapi/wfp_session.go`, `wmi/wmi.go`

- [ ] **Add `var _ io.Closer` checks to all handle/session types**

```go
// evtx/wevtapi.go — after EvtHandle.Close() definition (~line 25)
var _ io.Closer = EvtHandle(0)

// evtx/wevtapi.go — after EvtObjectArrayPropertyHandle.Close() (~line 240)
var _ io.Closer = EvtObjectArrayPropertyHandle(0)

// evtx/reader.go — after Bookmark.Close() (~line 279)
var _ io.Closer = Bookmark(0)

// netapi/wfp_session.go — after WfpSession.Close() (~line 40)
var _ io.Closer = (*WfpSession)(nil)

// wmi/wmi.go — after Session.Close() (~line 81, after Task 1)
var _ io.Closer = (*Session)(nil)
```

Also add `import "io"` where needed.

- [ ] **Build check**

Run: `go build ./...`
Expected: no errors

---

### Task 3: P1-2 — Fix os.go rtlGetNtVersionNumbers (remove NewLazySystemDLL)

**Files:**
- Modify: `os/os.go:401-411`

The proc `procRtlGetNtVersionNumbers` is already declared in `os/kernel32.go`. The function in `os.go` should use it instead of loading the DLL directly.

```go
// Current
func rtlGetNtVersionNumbers() (major, minor, build uint32) {
    mod := windows.NewLazySystemDLL("ntdll.dll")
    proc := mod.NewProc("RtlGetNtVersionNumbers")
    proc.Call(
        uintptr(unsafe.Pointer(&major)),
        uintptr(unsafe.Pointer(&minor)),
        uintptr(unsafe.Pointer(&build)),
    )
    build &^= 0xF0000000
    return
}

// Target
func rtlGetNtVersionNumbers() (major, minor, build uint32) {
    procRtlGetNtVersionNumbers.Call(
        uintptr(unsafe.Pointer(&major)),
        uintptr(unsafe.Pointer(&minor)),
        uintptr(unsafe.Pointer(&build)),
    )
    build &^= 0xF0000000
    return
}
```

Remove the unused `"golang.org/x/sys/windows"` import from `os/os.go` if it becomes unused.

- [ ] **Build check**

Run: `go build ./os/`
Expected: no errors

---

### Task 4: P1-3 — Fix %v → %w in sec/security.go

**Files:**
- Modify: `sec/security.go` (8 lines)

Replace `%v"` with `%w"` in `fmt.Errorf` calls that wrap an error argument:

| Line | Current | Target |
|------|---------|--------|
| 60 | `"WinVerifyTrustEx failed: %v"` | `"WinVerifyTrustEx failed: %w"` |
| 130 | `"OpenProcessToken failed: %v"` | `"OpenProcessToken failed: %w"` |
| 137 | `"LookupPrivilegeValue failed: %v"` | `"LookupPrivilegeValue failed: %w"` |
| 159 | `"AdjustTokenPrivileges failed: %v"` | `"AdjustTokenPrivileges failed: %w"` |
| 171 | `"RtlAdjustPrivilege failed: %v"` | `"RtlAdjustPrivilege failed: %w"` |
| 187 | `"AllocateAndInitializeSid failed: %v"` | `"AllocateAndInitializeSid failed: %w"` |
| 193 | `"CheckTokenMembership failed: %v"` | `"CheckTokenMembership failed: %w"` |
| 374 | `"NetGetJoinInformation failed: %v"` | `"NetGetJoinInformation failed: %w"` |

- [ ] **Build and test**

Run: `go build ./sec/ && go vet ./sec/`
Expected: no errors

---

### Task 5: P1-4 — wmi.Connect COM initialization robustness

**Files:**
- Modify: `wmi/wmi.go:29-67`

Replace scattered `CoUninitialize` calls in error paths with a `defer` pattern.

```go
// Current — Connect() has 4 separate ole.CoUninitialize() calls on each error path
func Connect(namespace ...string) (*Session, error) {
    ns := `root\cimv2`
    if len(namespace) > 0 && namespace[0] != "" {
        ns = namespace[0]
    }

    if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
        return nil, fmt.Errorf("CoInitializeEx 失败: %w", err)
    }

    unknown, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
    if err != nil {
        ole.CoUninitialize()
        return nil, fmt.Errorf("创建 SWbemLocator 失败: %w", err)
    }
    defer unknown.Release()

    locator, err := unknown.QueryInterface(ole.IID_IDispatch)
    if err != nil {
        ole.CoUninitialize()
        return nil, fmt.Errorf("QueryInterface SWbemLocator 失败: %w", err)
    }
    defer locator.Release()

    serviceVar, err := oleutil.CallMethod(locator, "ConnectServer", ns)
    if err != nil {
        ole.CoUninitialize()
        return nil, fmt.Errorf("ConnectServer 失败: %w", err)
    }
    // ...
}

// Target
func Connect(namespace ...string) (s *Session, err error) {
    ns := `root\cimv2`
    if len(namespace) > 0 && namespace[0] != "" {
        ns = namespace[0]
    }

    if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
        return nil, fmt.Errorf("CoInitializeEx 失败: %w", err)
    }
    defer func() {
        if err != nil {
            ole.CoUninitialize()
        }
    }()

    unknown, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
    if err != nil {
        return nil, fmt.Errorf("创建 SWbemLocator 失败: %w", err)
    }
    defer unknown.Release()

    locator, err := unknown.QueryInterface(ole.IID_IDispatch)
    if err != nil {
        return nil, fmt.Errorf("QueryInterface SWbemLocator 失败: %w", err)
    }
    defer locator.Release()

    serviceVar, err := oleutil.CallMethod(locator, "ConnectServer", ns)
    if err != nil {
        return nil, fmt.Errorf("ConnectServer 失败: %w", err)
    }
    // ... rest unchanged
}
```

- [ ] **Build check**

Run: `go build ./wmi/`
Expected: no errors

---

### Task 6: P2-1 — sec package separation (optional: only if tests pass cleanly)

**Files:**
- Modify: `sec/security.go`, `sec/advapi32.go`, `sec/ntdll.go`

Move struct type definitions from `security.go` into the appropriate winapi files:

- `ElevationInfo` + `TokenGroupsAndPrivileges` → `sec/advapi32.go`
- Confirm `NETSETUP_JOIN_STATUS` is already in `sec/advapi32.go` (it is)

- [ ] **Build and test**

Run: `go build ./sec/ && go test ./sec/ -count=1`
Expected: no errors, tests pass

---

### Task 7: P3-1 — WFP ToGo() conversion methods

**Files:**
- Modify: `netapi/fwpuclnt.go`, `netapi/wfp_session.go`

- [ ] **Add ToGo() methods after FwpmCallout0 and FwpmFilter0 struct definitions**

```go
// netapi/fwpuclnt.go — after FwpmCallout0 struct (~line 207)
func (c *FwpmCallout0) ToGo() FwpmCallout {
    return FwpmCallout{
        CalloutKey:  c.CalloutKey,
        CalloutId:   c.CalloutId,
        Name:        windows.UTF16PtrToString(c.DisplayData.Name),
        Description: windows.UTF16PtrToString(c.DisplayData.Description),
        Flags:       c.Flags,
        ProviderKey: c.ProviderKey,
        ProviderData: c.ProviderData,
        LayerKey:    c.LayerKey,
    }
}

// netapi/fwpuclnt.go — after FwpmFilter0 struct (~line 227)
func (f *FwpmFilter0) ToGo() FwpmFilter {
    return FwpmFilter{
        FilterKey:           f.FilterKey,
        Name:                windows.UTF16PtrToString(f.DisplayData.Name),
        Description:         windows.UTF16PtrToString(f.DisplayData.Description),
        Flags:               f.Flags,
        ProviderKey:         f.ProviderKey,
        ProviderData:        f.ProviderData,
        LayerKey:            f.LayerKey,
        SublayerKey:         f.SublayerKey,
        Weight:              f.Weight,
        NumFilterConditions: f.NumFilterConditions,
        FilterConditions:    f.FilterConditions,
        Action:              f.Action,
        RawContext:          f.RawContext,
        ProviderContextKey:  f.ProviderContextKey,
        Reserved:            f.Reserved,
        FilterID:            f.FilterID,
        EffectiveWeight:     f.EffectiveWeight,
    }
}
```

- [ ] **Update wfp_session.go to use ToGo() methods**

```go
// In Callouts(), replace manual mapping loop body:
for _, c := range entries {
    result = append(result, c.ToGo())
}

// In Filters(), replace manual mapping loop body:
for _, f := range entries {
    result = append(result, f.ToGo())
}
```

- [ ] **Build and test**

Run: `go build ./netapi/`
Expected: no errors

---

### Task 8: P3-2 — BufferStrategy for svc package (optional)

**Files:**
- Modify: `svc/service.go`

Refactor `List()` to use `winapi.BufferQuery` for the `EnumServicesStatusEx` buffer.

Skip if `EnumServicesStatusEx` error pattern doesn't fit `BufferStrategy` cleanly.

---

### Task 9: Final verification

- [ ] **Full build and vet**

Run: `go build ./... && go vet ./...`
Expected: all packages build, no vet warnings
