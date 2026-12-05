# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## v1.1.0 — 2026-12-05

v1.1.0 reworks the structure, the API and the implementation of the library
along the lines of the Go standard library and `golang.org/x/sys/windows`.
**It is not compatible with v0.x.** The tags v0.0.1, v0.1.0-dev.1 and
v0.1.0-dev.2 are withdrawn: they do not build against the tree of this
release.

### Changed — package names

Each package that shadowed a package of the standard library now has a name of
its own, and the two packages whose abbreviations meant nothing are spelled
out.

| v0.x | v1.1.0 |
| --- | --- |
| `os` | `sysinfo` |
| `ps` | `process` |
| `ps/memscan` | `process/memscan` |
| `fs` | `file` |
| `sec` | `security` |
| `reg` | `registry` |
| `svc` | `service` |
| `netapi` | `network` |
| `pe` | `pefile` |
| `obj` | `kernel` |
| `cmd/386scan` | `examples/sysinfo`, `examples/processes` |

`internal/directsys` and `internal/nttypes` are gone.

### Changed — API

Every call that can fail returns an `error`. The functions that changed most:

- `process`: `Open` returns a `*process.Process` that holds a handle and
  implements `io.Closer`; the queries are methods on it, such as `Path`,
  `Times`, `CommandLine`, `Modules`, `Handles` and `Suspend`. `List` returns
  `[]process.Entry` instead of `[]windows.ProcessEntry32`, and `Stats`
  returns `[]process.Stat`.
- `security`: `EnablePrivilege(name string) error` replaces the former
  `bool` result and the numeric privilege argument. `EnableDebugPrivilege`
  and `EnableDebugPrivilegeNative` are `EnableDebugPrivilege`.
- `sysinfo`: `OSVersion() (Version, error)`, `BootTime() (time.Time, error)`
  and the other queries return their results as types of the package, and an
  error where Windows can fail.
- Names follow the Go rules for initialisms: `ID` instead of `Id`, `XML`
  instead of `Xml`, and `Is64Bit` instead of `Is64`.
- Sibling functions carry no `Get` prefix: `evtx.Events`, `file.Attrs`,
  `file.DiskIO`, `network.NetIO` and `registry.Value`.
- Public results no longer expose types of `golang.org/x/sys/windows` unless
  they are handles or constants. The timeline packages report their times as
  `time.Time`, and the file times of `file.CreateTime`, `file.AccessTime` and
  `file.ModifyTime` are times as well.
- Exported types that hold a handle implement `io.Closer`.
- `process/memscan` reports addresses as `uint64`, so that a 32-bit scanner
  examines a 64-bit process above 4 GiB as well. `process.Region` and the
  other results of the package are types of the package.

The API changes of the packages whose import path did not change, as
`apidiff` reports them:

```
evtx
  incompatible: GetEvents removed
  compatible:   Events added, ErrNoMoreItems added, ErrUnsupported added

timeline/amcache, timeline/bam, timeline/lnk, timeline/prefetch,
timeline/shellbags, timeline/shimcache, timeline/userassist
  incompatible: the time fields of the results changed from
                golang.org/x/sys/windows.Filetime to time.Time
  compatible:   ErrUnsupported added to amcache and bam

dns, task, timeline/usb, wmi
  no API change
```

### Changed — build

- The module declares Go 1.20 and requires `golang.org/x/sys` v0.30.0, the
  last release of that module whose `go.mod` accepts Go 1.20. The Go 1.20
  toolchain of Windows XP builds the tree as it is, without the patched copy
  of `golang.org/x/sys` that the earlier builds needed.

### Changed — versioning

- `go.mod` retracts v0.0.1, v0.1.0-dev.1 and v0.1.0-dev.2, so the Go module
  proxy reports them as retracted as well as this file does.

### Added

- `ErrUnsupported` in the packages whose calls need a version of Windows
  (`process`, `evtx`, `network`, `timeline/bam`, `timeline/amcache`), and
  `evtx.ErrNoMoreItems` for the end of an event enumeration. Callers compare
  them with `errors.Is`.
- `ErrUnsupported` in `timeline/srum` and `timeline/shimcache` for the calls
  that are not implemented yet.
- `docs/code-style.md`, `CONTRIBUTING.md`, `SECURITY.md` and
  `docs/signature-design.md`.
- Continuous integration on Windows for 386 and amd64, with the race
  detector on amd64, coverage, `staticcheck`, `govulncheck`, `actionlint`
  and a build with Go 1.20.
- `examples/sysinfo` and `examples/processes`.
- Tests of the structures that go into Windows, of the parsers with
  synthetic input, and of the process queries against helper processes that
  the test binary starts.

### Removed

- The XOR-obfuscated API names, the assembly that issued syscalls directly
  and `ps/inject`, with their documentation. The library was never about
  evading endpoint protection, and the two only obscured what the code did.
- The internal planning documents and the handoff notes.
- Around thirty procedures that no caller used.

### Fixed

- `security` looked up the privileges of a token by number, with
  `SE_GROUP_INTEGRITY` in place of the privilege; it looks the name up by LUID.
- `kernel` ignored the error code of the retry that it made.
- `network` built a slice with `reflect.SliceHeader`, which the runtime no
  longer supports.
- `file.DiskIO` asks the physical disk that holds the volume, because Windows
  no longer gives a volume the counters of `IOCTL_DISK_PERFORMANCE`.
- `sysinfo` reads the keys of the host in the 64-bit view of the registry,
  where a 32-bit process finds the identifier of the computer.
- `security` formatted the attributes of a privilege or a SID with a verb
  that called the formatting again, which ended the stack of every caller
  that met an unknown bit.
- `wmi` took the `S_FALSE` of an initialized COM apartment for a failure,
  and a query that runs on a thread of another apartment now initializes COM
  on its own thread.
- `dns.Cache` allocated what a corrupt count of the undocumented cache table
  asked for and read names through pointers that the table does not hold on
  current versions of Windows. It reports `ErrLayout` until the package reads
  the layout of a version.
- `process.Exited` waits on the handle of the process, which needs the
  `SYNCHRONIZE` right.
- The system calls pass through declarations that `mksyscall` turns into
  typed wrappers, so a caller hands over a handle, a structure or a length
  instead of converting a pointer to `uintptr` itself. The calls that a
  version of Windows may lack keep the lazy loading in `internal/winapi`,
  which reports the absence as an error where a generated wrapper would
  panic. `golang.org/x/sys/windows` supplies the calls that it has.

### Security

- The parsers of PE files, LNK files, Prefetch files and Shimcache validate
  counts and offsets before they use them, bound their loops and cap their
  allocations, and each has a fuzz target. `pefile` reads the headers through
  `debug/pe` and keeps its own parsing to the tables that `debug/pe` leaves
  alone.
- `security` describes the signer information of a message with structures of
  the API instead of a table of offsets per pointer width, which the 32-bit
  build read wrongly.

## v0.1.0-dev.2 and earlier

The releases before v1.1.0 are withdrawn. Their API and structure differ from
this release, and nothing in them is supported.
