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

## XP/386 兼容构建

项目支持 `GOARCH=386 GOOS=windows` 交叉编译，生成在 Win11-64 (WoW64) 和 Windows XP 上均可运行的二进制。

### 工具链

- **官方 Go 1.20 (amd64)** — 日常开发、Win7+ 测试（`F:\Program Files\Go`）
- **go1.20-nt51 (386 fork)** — XP 兼容构建（`C:\Users\kitsch\sdk\go1.20-nt51\go`）

来自 [BieHDC/go-backports](https://github.com/BieHDC/go-backports) 的自定义 Go 1.20 fork，修复了 `x/sys/windows.NewLazySystemDLL` 在 XP 上因 `LOAD_LIBRARY_SEARCH_SYSTEM32` 崩溃的问题。

### Proc 懒加载

`internal/winapi/proc.go` 中的 `Proc` 类型使用 `sync.Once` 懒加载（`syscall.LoadLibrary` + `GetProcAddress`），将 DLL 解析从 init 时 panic 推迟到首次 `Call()`/`CallRet()` 时返回 error。XP 上不存在的 DLL（wevtapi、fwpuclnt、crypt32 等）不会导致进程崩溃，仅受影响的功能返回 error。

详见 [docs/xp-compat-proc-refactor.md](docs/xp-compat-proc-refactor.md)。

### 构建命令

```bash
# 386 构建（go1.20-nt51 工具链）
$env:GOROOT = "$env:USERPROFILE\sdk\go1.20-nt51\go"
& "$env:USERPROFILE\sdk\go1.20-nt51\go\bin\go.exe" build -o output.exe ./cmd/target

# 386 测试
$env:GOROOT = "$env:USERPROFILE\sdk\go1.20-nt51\go"
& "$env:USERPROFILE\sdk\go1.20-nt51\go\bin\go.exe" test ./...
```
