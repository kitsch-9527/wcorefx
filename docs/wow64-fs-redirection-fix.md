# WoW64 FS Redirection 修复计划

## 问题

`toolbox-xp.exe`（32-bit, nt51 编译）在 64-bit Windows 11 上运行时，所有对
`C:\Windows\System32\` 的 `CreateFile`/`os.Open()`/`os.Stat()` 调用被 WoW64
文件系统重定向（File System Redirector）透明地映射到 `C:\Windows\SysWOW64\`。

由于绝大多数内核驱动文件（.sys, ntoskrnl.exe, hal.dll）不存在于 SysWOW64 目录，
导致驱动采集中 600+ 文件全部返回 "The system cannot find the file specified"。

**详细分析见：** `toolBoxCli` 项目 `F:\test-cli\base_20260623_103950\toolbox_run.log`

## 架构决策

- **修复位置：** `wcorefx`（而非 toolBoxCli）
- **方案：** 路径替换（`System32` → `Sysnative`），而非 `Wow64DisableWow64FsRedirection`
  - Sysnative 是 WoW64 提供的特殊别名，仅 32-bit 进程可见，指向真实的 64-bit System32
  - 优点：无线程级副作用、未被废弃、简单可靠
- **中间层模式：** wcorefx 内部函数透明地自动归一化路径，同时导出公开 API 供外部使用

## 阶段计划

### Phase 1：底层检测 + 路径归一化（`internal/winapi/`）

**新增文件：** `internal/winapi/wow64.go`

关键函数：
- `IsWow64() bool` — 检测当前进程是否运行于 WoW64
- `NormalizeSystemPath(path string) string` — 将路径中的 `\System32\` 替换为 `\Sysnative\`

逻辑：
```go
func IsWow64() bool {
    // 调用 kernel32!IsWow64Process(GetCurrentProcess(), &isWow64)
}

func NormalizeSystemPath(path string) string {
    if !IsWow64() { return path }
    // 大小写不敏感匹配 \System32\ → \Sysnative\
    idx = caseInsensitiveIndex(path, `\system32\`)
    if idx < 0 { return path }
    return path[:idx] + `\Sysnative\` + path[idx+len(`\system32\`):]
}
```

**修改文件：** `internal/winapi/kernel32_procs.go`
- 新增 `ProcIsWow64Process = NewProc("kernel32.dll", "IsWow64Process")`

### Phase 2：fs 包中间层导出（`fs/wow64.go` 新文件）

```go
package fs

import "github.com/kitsch-9527/wcorefx/internal/winapi"

// NormalizePath 公开的路径归一化函数，供外部调用方使用。
// 自动处理 WoW64 文件系统重定向。
func NormalizePath(path string) string { return winapi.NormalizeSystemPath(path) }
```

提供内部别名供 fs 包自身使用：
```go
func normalizePath(path string) string { return NormalizePath(path) }
```

### Phase 3：wcorefx 内部函数透明修复

#### fs/file.go

| 函数 | 修改 |
|------|------|
| `getFileTime` (L116) | `path` → `normalizePath(path)` before `CreateFile` |
| `setFileTime` (L139) | 同上 |
| `GetAttrs` (L162) | `path` → `normalizePath(path)` before `GetFileAttributes` |
| `SetAttrs` (L175) | 同上 |
| `getResourceVersionInfo` (L263) | `path` → `normalizePath(path)` before `GetFileVersionInfoSize` |
| `Sha1` (L405) | `path` → `normalizePath(path)` before `os.Open` |
| `Exists` (L429) | `path` → `normalizePath(path)` before `os.Stat` |

#### sec/signature.go

| 函数 | 修改 |
|------|------|
| `VerifyFileSignature` (L498) | `path` → `NormalizePath(path)` before `os.Stat` |
| `verifyWithWinTrust` (L163) | `path` → `NormalizePath(path)` before `UTF16PtrFromString` |
| `extractSignerInfo` (L200) | 同上 |

**注意：** `sec/signature.go` 需 import `github.com/kitsch-9527/wcorefx/fs`，使用 `fs.NormalizePath`。

### Phase 4：toolBoxCli 外部调用方适配

**核心改动：** `core/kernel/common/fileinfo/fileinfo.go`

```go
// 新增 import
import "github.com/kitsch-9527/wcorefx/fs"

func Get(path string) (FileMeta, error) {
    path = fs.NormalizePath(path)  // ← 新增
    fi, err := os.Stat(path)
    ...
}
```

其它使用 `fileinfo.Get()` 的调用方间接受益：
- `core/kernel/drv/driver.go`
- `core/process/process.go`
- `core/collectors/file/info.go`
- `core/collectors/autorun/resolve.go`

## 影响范围

| 调用链 | 修复前 | 修复后 |
|--------|--------|--------|
| `driver.go` → `fileinfo.Get(driverPath)` | ❌ os.Stat 被重定向 | ✅ Normalized |
| `driver.go` → `wcorefx.Sha1(driverPath)` | ❌ os.Open 被重定向 | ✅ fs.Sha1 自动归一化 |
| `driver.go` → `sec.VerifyFileSignature(driverPath)` | ❌ 所有操作被重定向 | ✅ sec 自动归一化 |
| `process.go` → `fileinfo.Get(modulePath)` | ❌ (如果 path 在 System32) | ✅ 间接修复 |
| `autorun/resolve.go` → `fileinfo.Get(dllPath)` | ❌ (如果 path 在 System32) | ✅ 间接修复 |

## 文件清单

### wcorefx（本仓库）

| 操作 | 路径 |
|------|------|
| 新增 | `internal/winapi/wow64.go` |
| 新增 | `fs/wow64.go` |
| 修改 | `internal/winapi/kernel32_procs.go` |
| 修改 | `fs/file.go` |
| 修改 | `sec/signature.go` |

### toolBoxCli（外部仓库）

| 操作 | 路径 |
|------|------|
| 修改 | `core/kernel/common/fileinfo/fileinfo.go` |

## 测试验证

1. **wcorefx 单元测试：** `go test ./internal/winapi/` — IsWow64/NormalizeSystemPath
2. **wcorefx 单元测试：** `go test ./fs/` — 现有测试不受影响
3. **toolBoxCli 集成测试：** 在 64-bit Windows 上用 32-bit toolbox-xp.exe 重新采集驱动
4. **关键检验点：** 驱动文件信息/SHA1/签名验证不再报错
