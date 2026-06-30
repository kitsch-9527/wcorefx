# wcorefx

## Version Control

This project uses **Jujutsu (jj)** for version management (colocated with git).

### Common Workflow

```bash
# Start new feature branch
jj new

# Code changes go into working copy automatically...

# Commit changes (creates a commit and starts new empty working copy)
jj commit -m "Add DNS cache enumeration"
# Or amend changes into last commit
jj squash

# View log / status / diff
jj log
jj st
jj diff --git

# Sync with remote
jj git fetch
jj rebase -d main

# Push (bookmark must exist first)
jj bookmark create my-feature
jj git push -b my-feature
```

### Key Differences from Git

- No staging area — working directory IS a commit (`@`)
- Commits are mutable (edit, squash, absorb, rebase freely)
- Bookmarks are jj's equivalent of git branches, but DON'T auto-advance
- Before pushing, move bookmark: `jj bookmark move my-feature --to @`

### Colocated Repo

Both `.jj/` and `.git/` exist. jj and git commands can be used interchangeably, but prefer jj for daily work. Don't mix commands while the working copy has changes.

### Commit Messages

Use imperative verb phrase, sentence case, no full stop:
- `"Add user authentication to login endpoint"`
- `"Fix null pointer in payment processor"`
- `"Update dependencies to latest versions"`

## Agent skills

### Issue tracker

Issues live as GitHub issues, managed via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Five-label vocabulary: needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout — CONTEXT.md + docs/adr/ at the repo root. See `docs/agents/domain.md`.

## Single Build Target: XP/386

本项目只有**一个编译目标**，无 amd64 构建：

```
GOARCH=386 GOOS=windows  // 唯一目标
```

此 32-bit 二进制必须同时满足：
- **Windows XP (32-bit)** — 原生运行
- **Windows 11 (64-bit, WoW64)** — 功能完整运行

即 "build once, run everywhere" — 一个二进制覆盖从 XP 到 Win11 的所有 Windows 版本。

### 工具链

- **go1.20-nt51 (386 fork)** — 唯一构建工具链（`%USERPROFILE%\sdk\go1.20-nt51\go`）
  来自 [BieHDC/go-backports](https://github.com/BieHDC/go-backports) 的自定义 Go 1.20 fork，修复了 `x/sys/windows.NewLazySystemDLL` 在 XP 上因 `LOAD_LIBRARY_SEARCH_SYSTEM32` 崩溃的问题。
- **官方 Go 1.20 (amd64)** — 仅用于日常开发辅助（代码补全、本地测试），**不用于发布构建**

### Proc 懒加载

`internal/winapi/proc.go` 中的 `Proc` 类型使用 `sync.Once` 懒加载（`syscall.LoadLibrary` + `GetProcAddress`），将 DLL 解析从 init 时 panic 推迟到首次 `Call()`/`CallRet()` 时返回 error。XP 上不存在的 DLL（wevtapi、fwpuclnt、crypt32 等）不会导致进程崩溃，仅受影响的功能返回 error。

详见 [docs/xp-compat-proc-refactor.md](docs/xp-compat-proc-refactor.md)。

### WoW64 FS Redirection 修复

32-bit 二进制在 64-bit Windows 上运行时，所有对 `C:\Windows\System32\` 的 `CreateFile`/`os.Open()`/`os.Stat()` 调用被 WoW64 FS 重定向透明地映射到 `C:\Windows\SysWOW64\`。由于绝大多数内核驱动文件（.sys、ntoskrnl.exe）不存在于 SysWOW64，会导致文件不存在错误。

**解决方案：路径归一化（`System32` → `Sysnative`）**

- `internal/winapi/wow64.go` — `IsWow64()` 检测 + `NormalizeSystemPath()` 替换路径中的 `\System32\` 为 `\Sysnative\`
- `fs/wow64.go` — `NormalizePath()` 公开 API，供外部调用方使用
- `fs/file.go` 内部函数（getFileTime、Sha1、Exists 等 7 个）已自动调用 `normalizePath()`
- `sec/signature.go`（VerifyFileSignature、verifyWithWinTrust、extractSignerInfo）已自动调用 `NormalizePath()`

**外部代码使用：**
```go
import "github.com/kitsch-9527/wcorefx/fs"
path = fs.NormalizePath(path)
```

选择 `Sysnative` 而非 `Wow64DisableWow64FsRedirection` 的理由：无线程级副作用、微软未废弃、仅 32-bit 进程可见。

详见 [docs/wow64-fs-redirection-fix.md](docs/wow64-fs-redirection-fix.md)。

### 构建命令

> **⚠️ `GO111MODULE` 环境变量：** 当前系统默认设为 `off`。
> 本项目使用 Go Modules，直接在 shell 中运行 `go build` / `go test` 前必须先设置：
> ```powershell
> $env:GO111MODULE = "on"
> ```
> 构建脚本已自动处理此问题。

```bash
# 构建（386，go1.20-nt51 工具链）
$env:GOROOT = "$env:USERPROFILE\sdk\go1.20-nt51\go"
& "$env:USERPROFILE\sdk\go1.20-nt51\go\bin\go.exe" build -o output.exe ./cmd/target

# 测试
$env:GOROOT = "$env:USERPROFILE\sdk\go1.20-nt51\go"
& "$env:USERPROFILE\sdk\go1.20-nt51\go\bin\go.exe" test ./...
```
