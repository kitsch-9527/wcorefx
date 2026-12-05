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

## Build Targets

The library is maintained for two build targets:

```
GOOS=windows GOARCH=386    // primary: one binary for 32-bit Windows and for WoW64 on 64-bit Windows
GOOS=windows GOARCH=amd64  // native 64-bit builds
```

CI builds and tests both targets with the official Go toolchain declared in `go.mod`.

### Toolchains

- **Official Go** (the version in `go.mod` and the latest stable release) — used for development, CI and releases.
- **go1.20-nt51** — optional, for binaries that must run on Windows XP. See "XP compatibility" below.

### XP compatibility

The source stays at the level of language and standard library of Go 1.20 so that it also
compiles with the community `go1.20-nt51` toolchain from
[BieHDC/go-backports](https://github.com/BieHDC/go-backports).

CI builds, vets and compiles the tests with the official Go 1.20.14 for 386 and amd64
(job `go120`). Go 1.20 refuses to compile a module that declares a newer Go version, and
`golang.org/x/sys` declares Go 1.24, so the job lowers the declaration in a copy of it. A
toolchain that does not do the same cannot build this module without that change.

CI does not run the community toolchain and runs no tests on XP; running on XP is verified by
hand.

Consequences for day-to-day work:

- Do not use Go 1.21+ features: the `min`/`max` builtins, the `slices`, `maps` and `cmp`
  packages, `errors.ErrUnsupported`, `sync.OnceValue`, range over integers.
- Loop variables are shared between iterations. Copy them (`x := x`) before capturing them in a
  closure or taking their address.

### Lazy DLL loading

DLL procedures are resolved on first use. On Windows XP an API that does not exist there
(wevtapi, fwpuclnt, ...) makes the calling function return an error instead of crashing.

### WoW64 file system redirection

A 32-bit process on 64-bit Windows has `C:\Windows\System32\` redirected to
`C:\Windows\SysWOW64\`. Paths that must reach the real System32 directory are rewritten to
use `Sysnative`:

- `internal/winapi/wow64.go` — `IsWow64()` and `NormalizeSystemPath()`
- `file/wow64.go` — `NormalizePath()`, the public wrapper
- `file/file.go` and `security/signature.go` normalize paths before opening system files

### Commands

```bash
go build ./...
go vet ./...
go test ./...
GOARCH=386 go test ./...   # also runs the tests that exist only for the 386 build
```

If the shell has `GO111MODULE=off`, set it to `on` or `auto` first; otherwise the go command
ignores `go.mod`.
