# Coding style

This document describes how code in this repository is written and reviewed.
The reference points are the Go standard library and
`golang.org/x/sys/windows`. Where this document is silent, do what they do.

1. [Toolchain and automation](#1-toolchain-and-automation)
2. [Packages and files](#2-packages-and-files)
3. [Naming](#3-naming)
4. [Errors](#4-errors)
5. [System calls](#5-system-calls)
6. [Resources and concurrency](#6-resources-and-concurrency)
7. [Documentation comments](#7-documentation-comments)
8. [Parsing untrusted input](#8-parsing-untrusted-input)
9. [Tests](#9-tests)
10. [Commits and pull requests](#10-commits-and-pull-requests)

## 1. Toolchain and automation

**Go version.** The version in `go.mod` is the oldest supported toolchain.
CI tests that version and the latest stable release.

**Language level.** Source code, tests included, stays at the level of
language and standard library of Go 1.20. The library is also built with a
community Go 1.20 toolchain for Windows XP, and a newer toolchain would
accept constructs that the older one rejects. In practice this rules out:

- the `min` and `max` builtins,
- the `slices`, `maps` and `cmp` packages,
- `errors.ErrUnsupported`,
- `sync.OnceValue` and `sync.OnceFunc`,
- range over integers.

Because loop variables are shared between iterations, copy them
(`x := x`) before capturing them in a closure or taking their address.

CI builds, vets and compiles the tests with Go 1.20.14 for both
architectures to catch slips. `-gcflags=-lang=go1.20` with a newer toolchain
is not enough for that, because it restricts the language but not the
standard library. The module declares Go 1.20 and requires
`golang.org/x/sys` v0.30.0, whose `go.mod` accepts Go 1.20, so the job
builds the tree as it is.

**Formatting.** `gofmt` output is mandatory. Imports go in three groups, in
this order: the standard library, third-party packages, then this module.

**Static analysis.** `go vet` and `staticcheck` must be clean. Staticcheck
runs with every check enabled; the list of disabled checks lives in
`staticcheck.conf` and is meant to shrink, not grow. Suppress a finding with
a `//lint:ignore` directive only when the check is wrong, and state the
reason. Never disable a check for the whole repository to make one finding
go away.

**Generated code.** Files whose header says `Code generated ... DO NOT EDIT.`
are produced by `go generate ./...` and are never edited by hand. CI runs
`go generate` and fails if the result differs from what is committed. The
generator pinned in `internal/winapi/mksyscall.go` needs a newer toolchain
than Go 1.20; the generated file is committed, so a Go 1.20 build does not
run it.

**Line endings and artifacts.** Text files are stored and checked out with
LF line endings (`.gitattributes`). Compiled binaries, IDE settings and
agent configuration are not committed.

**Library hygiene.** Code in this module never panics on invalid input, never
writes to standard output or standard error, never calls `os.Exit` and never
terminates the process. Failures are returned as errors. An `init` function
only computes constants; anything that can fail runs lazily on first use.

## 2. Packages and files

**Package names** are lowercase, single, complete words and do not collide
with the standard library: `process`, not `ps`; `sysinfo`, not `os`. One
package shares its name with a package it wraps, `registry`, because that
is what callers look for; a program that needs both imports one of them
under an alias.

**One domain per package.** Code that several packages need belongs in
`internal/`. Packages outside `internal/` form the public API and may only
import `internal/` packages that are below the same module root.

**File names** describe their content:

| Suffix                | Used for                                                   |
| --------------------- | ---------------------------------------------------------- |
| `<topic>.go`          | default                                                    |
| `<topic>_windows.go`  | code that only builds on Windows                           |
| `<topic>_386.go`      | code specific to `GOARCH=386`                              |
| `<topic>_amd64.go`    | code specific to `GOARCH=amd64`                            |
| `doc.go`              | the package comment of a package with a long documentation |
| `z<topic>_windows.go` | generated code                                             |
| `<topic>_test.go`     | tests, in the same package or in `xxx_test`                |
| `<topic>_386_test.go` | tests that only exist for `GOARCH=386`                     |

**Build constraints.** A file that imports a Windows-only package starts with
`//go:build windows`, followed by a blank line. The legacy `// +build` lines
are not used.

**`unsafe`.** Conversions between `unsafe.Pointer` and `uintptr` appear in
two places only: `internal/winapi` and declarations of structures that are
passed to the operating system. Everywhere else, pointers are passed as
pointers.

## 3. Naming

- Exported names do not repeat the package name: `pefile.File`, not
  `pefile.PEFile`; `kernel.Modules`, not `kernel.KernelModules`.
- Initialisms are all caps or all lowercase: `ID`, `URL`, `API`, `CPU`,
  `DNS`, `GUID`, `SID`, `TCP`, `UDP`, `XML`, `JSON`, `WMI`. `CalloutID`, not
  `CalloutId`; `RenderEventXML`, not `RenderEventXml`.
- A function that returns a value does not start with `Get`: `Memory()` and
  `CPU()`, not `GetMemory()` and `GetCPUInfo()`.
- A boolean parameter that selects between two behaviours is replaced by two
  functions or by an option. Parameters that are mutually exclusive are not
  combined into one signature.
- Receiver names are short and identical for every method of a type
  (`f *File`). They are never `this`, `self` or the package name.
- Errors are named `ErrSomething` when they are values and `SomethingError`
  when they are types.
- Identifiers that mirror the Windows SDK — constants, structures and their
  fields declared in `internal/winapi` — keep the SDK spelling, so that they
  can be compared with the headers: `MEMORY_BASIC_INFORMATION`,
  `MEM_COMMIT`, `PAGE_READWRITE`. A constant or type that `golang.org/x/sys`
  already provides is imported, not declared a second time.
- Names coined by this module use CamelCase. Leading underscores and
  ALL_CAPS are not used for them.

## 4. Errors

- A function that performs a system call returns an `error`. It does not
  report failure with `false`, a zero value or an empty string.
- The zero value of a result type carries no meaning of its own. A function
  that cannot find what it was looking for either returns
  (`nil`, `io/fs.ErrNotExist`) or documents that `nil` is the normal result.
- Errors are wrapped with context, as a lowercase phrase naming the operation
  and the values involved:

  ```go
  if err := adjustTokenPrivileges(luid, windows.SE_PRIVILEGE_ENABLED); err != nil {
  	return fmt.Errorf("enable privilege %q: %w", name, err)
  }
  ```

  The phrase is not capitalized, does not end with punctuation and does not
  start with the name of the Windows API. `%w` is used so that callers can
  inspect the cause.
- Errors are compared with `errors.Is` and `errors.As`, never with `==`.
  When callers need to tell "nothing left" from a real failure, the package
  exports a sentinel such as `ErrNoMoreItems` or `ErrShortBuffer`.
- An API that does not exist on every supported Windows version returns an
  error when it is missing. It never panics. Where callers need one test for
  this case, the package wraps the cause in `ErrUnsupported`.
- Errors are not discarded. `_ = f.Close()` is acceptable during cleanup and
  says so in a comment. The first call of a query-size-then-fetch sequence
  must verify that the failure is the expected one, for example
  `ERROR_INSUFFICIENT_BUFFER`.
- Error messages are written in English.

## 5. System calls

Windows API bindings live in `internal/winapi` and nowhere else.

1. If `golang.org/x/sys/windows` already wraps the function, use it.
2. Otherwise declare it once with a `//sys` line and let
   `go generate` produce the wrapper. Declarations are grouped by DLL in
   `syscall_windows.go`; the output is `zsyscall_windows.go`.

| What the API returns                     | Declaration                                        |
| ---------------------------------------- | -------------------------------------------------- |
| `BOOL`, zero means failure               | `[failretval==0]`                                  |
| A Win32 error code                       | `[failretval!=0]`                                  |
| A handle, zero or `INVALID_HANDLE_VALUE` | `(handle HANDLE, err error) [failretval==0]`       |
| An `NTSTATUS`                            | `(ntstatus error) [failretval!=0]`                 |
| Nothing                                  | no `error` result                                  |
| The API is missing on Windows XP         | a `?` after the function name                      |

```go
//sys	EnumDeviceDrivers(lpImageBase *uintptr, cb uint32, lpcbNeeded *uint32) (err error) [failretval==0] = psapi.EnumDeviceDrivers
//sys	FwpmEngineClose0(engineHandle HANDLE) (err error) [failretval!=0] = fwpuclnt.FwpmEngineClose0
//sys	NtQueryObject(handle HANDLE, class uint32, info uintptr, len uint32, returnLen *uint32) (ntstatus error) [failretval!=0] = ntdll.NtQueryObject
//sys	EvtQuery(session EvtHandle, path *uint16, query *uint16, flags uint32) (handle EvtHandle, err error) [failretval==0] = wevtapi.EvtQuery
```

- Parameters have their real types: `*uint16`, `string`, `[]T`, `*Struct`.
  Callers never write `uintptr(unsafe.Pointer(&x))`.
- Structures that are passed to the operating system are declared in
  `types_windows.go`. Each has a test that asserts `unsafe.Sizeof`, with the
  expected value for `GOARCH=386` and for `GOARCH=amd64`.
- The query-size-then-fetch sequence is written once, as a helper. The
  helper accepts only the error codes that mean "buffer too small" on the
  first call and gives up after a bounded number of attempts.
- `NTSTATUS` values are returned as `windows.NTStatus` and inspected with
  `errors.Is`.

## 6. Resources and concurrency

- Handles are released with `defer windows.CloseHandle(h)` in the function
  that opened them. Memory handed out by the system (`LocalFree`,
  `WTSFreeMemory`, `NetApiBufferFree`) is treated the same way.
- An exported type that owns a handle implements `io.Closer`. Its
  documentation says who calls `Close` and what happens on a second call.
- Exported types carry no package-level mutable state. Initialization that
  can run more than once uses `sync.Once`. The documentation states whether
  a value is safe for concurrent use.
- A function that returns a handle, a slice or a string says whether the
  caller owns it.

## 7. Documentation comments

- Every exported identifier has a doc comment. Every package has a package
  comment, `Package x ...`, in the file that holds the package's main types
  or in `doc.go`.
- The comment starts with the identifier and a verb in the present tense,
  then complete sentences: what the function does, what it returns, which
  errors it can return, what it changes and which Windows version it needs.

  ```go
  // EnableDebugPrivilege enables SeDebugPrivilege for the current process.
  //
  // It returns nil when the privilege is already enabled. The returned error
  // wraps the syscall.Errno reported by AdjustTokenPrivileges.
  func EnableDebugPrivilege() error
  ```

- Parameters and results are described in prose. Indented "parameter list"
  blocks are not used; gofmt renders them as code.
- A long package comment is split into sections with `# ` headings. A parser
  of untrusted input has a `# Security` section.
- Comments explain why the code is written the way it is, not what the next
  statement does. Commented-out code, author names and dates are not
  committed. A `TODO` names the issue that tracks it.
- Documentation is written in English and changes together with the code it
  describes.

## 8. Parsing untrusted input

Several packages parse files and registry values that come from other
machines: PE files, shortcut files, prefetch files, event records. Such
input is treated as hostile.

- Every count and offset is validated before it is used: against the size
  recorded in the structure's own directory, then against the length of the
  input.
- Allocations have an upper bound. Loops end when the input ends.
- A decode that is not possible returns an error that names the structure
  and the offset. It never panics and never indexes past the end of a slice.
- Every file format parser has a fuzz target and unit tests with known
  bytes under `testdata/`.

## 9. Tests

- Tests are table driven, with one `t.Run` per case, and they assert
  something. A test that only logs is not a test.
- Standard helpers are used: `t.Helper` in helpers, `t.TempDir` for files,
  `t.Cleanup` for everything a test acquires. Tests that can run in parallel
  call `t.Parallel`.
- Fixtures live under `testdata/`. They are synthetic or sanitized, and a
  comment says where the bytes come from. A test does not depend on files,
  registry keys or processes of the machine it runs on.
- A test that needs a privilege, a console, WoW64 or a particular live state
  skips with a reason when the precondition is missing. A test that changes
  system state — suspending a process, writing a registry key — runs only
  when an environment variable asks for it.
- Tests for the public API live in an external test package
  (`package xxx_test`); white-box tests stay in the package.
- Results are compared with `reflect.DeepEqual`. Test names follow
  `TestFunctionName_scenario`. Table fields are called `name`, `in`, `want`,
  `wantErr`.

```go
func TestParsePath(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		root   registry.Key
		subKey string
	}{
		{name: "abbreviated root", in: `HKLM\SOFTWARE\Microsoft`, root: registry.LOCAL_MACHINE, subKey: `SOFTWARE\Microsoft`},
		{name: "trailing backslash", in: `HKLM\SOFTWARE\`, root: registry.LOCAL_MACHINE, subKey: `SOFTWARE`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, subKey, err := ParsePath(tt.in)
			if err != nil {
				t.Fatalf("ParsePath(%q): %v", tt.in, err)
			}
			if root != tt.root || subKey != tt.subKey {
				t.Errorf("ParsePath(%q) = %v, %q; want %v, %q", tt.in, root, subKey, tt.root, tt.subKey)
			}
		})
	}
}
```

## 10. Commits and pull requests

- Every commit builds and passes CI.
- A commit does one kind of thing. Mechanical changes — renames, formatting —
  get their own commits, so that `git log --follow` and `git blame` stay
  useful.
- The commit subject is an imperative sentence without a full stop. The body
  explains why the change was made and what it affects.
- A pull request describes what changed and why, lists any change to the
  public API, and says how the change was verified.
- Before asking for review: `gofmt`, `go vet` and `staticcheck` are clean; new
  functions have a doc comment and a test; generated code is up to date; the
  README and the changelog mention user-visible changes.
