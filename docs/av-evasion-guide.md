# AV False-Positive Mitigation Guide

## Why wcorefx Triggers AV

`wcorefx` is a Windows system introspection library. Some of its legitimate capabilities overlap with techniques used by malware:

| Capability | Malware Use | Legitimate Use |
|------------|-------------|----------------|
| `CreateRemoteThread` + `VirtualAllocEx` + `WriteProcessMemory` | DLL injection | Security tooling, game mod loaders, EDR agents |
| `NtReadVirtualMemory` | Process memory dumping | Debuggers, process info tools, backup agents |
| `VirtualQueryEx` | Memory region enumeration | Memory scanners, forensic tools, leak detectors |

When these APIs appear together in a binary's import table or `.rdata` section, AV heuristics and signatures (e.g. `Backdoor/Meterpreter.ax`) may flag the binary.

## Mitigation Architecture

```
Source code → Sub-package boundaries → Linker DCE → PE binary
                                                    │
                              ┌─────────────────────┤
                              │                     │
                         Safe imports          Unsafe imports
                         only safe procs       linked as needed
```

### Layer 1: Sub-package Isolation

AV-triggering code is separated into sub-packages:

- `ps/inject/` — `CreateRemoteThread`, `VirtualAllocEx`, `WriteProcessMemory`
- `ps/memscan/` — `VirtualQueryEx`, `NtReadVirtualMemory`
- `ps/` — only safe process introspection

`go test ./ps` compiles only the safe package. The inject and memscan sub-packages are excluded by Go's natural compilation model — they are only compiled when explicitly imported or tested.

### Layer 2: File-Level Proc Separation

Within `internal/winapi/`, proc declarations are split by risk tier into separate files:

| File | Procs | Risk |
|------|-------|------|
| `kernel32_procs.go` | `GetSystemTimes`, `GetNativeSystemInfo`, etc. | Safe |
| `kernel32_mem_procs.go` | `VirtualQueryEx` | Medium |
| `kernel32_inject_procs.go` | `VirtualAllocEx`, `CreateRemoteThread`, etc. | High |

This gives Go's linker clear dead-code-elimination boundaries. A binary importing only safe `kernel32` procs will not contain the injection proc symbols.

### Layer 3: Runtime Resolution

`internal/winapi/NewProc` uses `windows.NewLazySystemDLL` + `GetProcAddress` to resolve function addresses at runtime. This means Win32 API names never appear in the PE import table (IAT). They only appear as strings in `.rdata`, which is addressed by Layers 1 and 2.

## Maintenance Rules

### Adding a new Win32 API

1. Classify the API by risk:
   - **Safe** (normal system query): Add to existing safe proc file (e.g. `kernel32_procs.go`)
   - **Medium** (memory read/query): Add to `*_mem_procs.go` or create a new risk-tier file
   - **High** (injection/process manipulation): Add to `*_inject_procs.go`

2. Check whether the API is used by safe `ps/` code or only by sub-packages:
   - If used only by `ps/inject` or `ps/memscan`, it's automatically excluded from `go test ./ps`
   - If used by `ps/` directly, it will be present in all `ps` test binaries — consider whether the API alone is likely to trigger AV

### Adding a new capability

- **Safe introspection** → add to `ps/package_name.go`
- **Memory scanning** → add to `ps/memscan/`
- **DLL/process manipulation** → add to `ps/inject/`

### Verifying test binary hygiene

When adding code that touches Win32 APIs:

```powershell
# 1. Build the safe test binary
go test -c -o C:\tmp\safety_check.exe .\ps\

# 2. Scan for suspicious strings
Select-String -Path C:\tmp\safety_check.exe -Pattern `
    "CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|VirtualFreeEx" -SimpleMatch

# 3. Expected: no matches for these strings in the safe binary
```

## If False Positives Persist

If `go test ./ps` continues to trigger AV after sub-package isolation:

1. **Identify remaining suspicious strings** in the binary:
   ```powershell
   Select-String -Path .\ps.test.exe -Pattern "NtReadVirtualMemory|VirtualQueryEx" -SimpleMatch
   ```

2. **Add string obfuscation** — xor-encrypt the function name in the proc declaration:
   ```go
   // Before
   ProcFoo = NewProc("kernel32.dll", "Foo")

   // After
   var key = byte(0xAA)
   func init() {
       name := xorDecrypt([]byte{0xCB, 0xCF, 0xCF}, key) // "Foo"
       ProcFoo = NewProc(xorDecrypt([]byte{0x...}, key), name)
   }
   ```

3. **Or use garble** — compile-time obfuscation, zero code changes:
   ```bash
   garble -literals -tiny build ./...
   ```

## FAQ

> **Why not just use CGO_ENABLED=0?**

`CGO_ENABLED=0` helps (Go generates a leaner PE), but doesn't eliminate API name strings from `.rdata`. The sub-package approach is more fundamental — it prevents the strings from being linked at all.

> **Will `ps/memscan` binaries still be flagged?**

Possibly. `VirtualQueryEx` + `NtReadVirtualMemory` together are less suspicious than the injection triad, but some AV may still flag them. If distributing binaries that import `ps/memscan`, test with your target AV first.

> **Can I build a single binary that includes everything?**

Yes — `go test ./ps/...` or `go build ./...` compiles everything. These binaries will contain all Win32 strings and may be flagged. This is expected. The sub-package structure lets you choose what to include.

> **What about signing?**

Authenticode signing reduces false positives. AV engines weight signed binaries higher. If distributing binaries, sign them. But signing doesn't bypass signature-based detection — a signed Meterpreter would still be detected.
