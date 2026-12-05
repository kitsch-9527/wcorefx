# wcorefx

Windows system programming for Go: the parts of the Windows API that the
standard library does not cover, written in the style of the standard
library and of [`golang.org/x/sys/windows`](https://pkg.go.dev/golang.org/x/sys/windows).

[![CI](https://github.com/kitsch-9527/wcorefx/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/kitsch-9527/wcorefx/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/kitsch-9527/wcorefx.svg)](https://pkg.go.dev/github.com/kitsch-9527/wcorefx)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## What it is

A library of small packages, each of which answers one question about a
Windows machine: which version it runs, which processes and services are
running, which files a process holds open, which drivers the kernel loaded,
what the event log records, and what the forensic artifacts of a system say
about what ran on it.

The packages follow the conventions of the standard library:

- every call that can fail returns an `error`, and the errors say what failed
  in lower-case English;
- exported types that hold a handle implement `io.Closer`;
- the results are types of this module, not structures of the Windows API;
- the comments are godoc, so `go doc` is the reference for the API.

## What it is not

It is not a toolkit for hiding from endpoint protection. Earlier versions
carried obfuscated API names, a direct syscall path and a DLL injector;
v1.1.0 removed them, and the library does not load code into other processes.

## Not implemented yet

A call whose result the library cannot produce reports its state instead of
returning a wrong answer:

- `dns.Cache` reports `ErrLayout` until the package reads the layout of the
  version of Windows that it runs on.
- `timeline/srum.Parse` reports `ErrUnsupported`; the package has no ESE
  parser.
- `timeline/amcache.Parse` reads the live registry only; it does not parse an
  offline `Amcache.hve`.
- `timeline/shimcache.ParseFromHive` reports `ErrUnsupported`.
- `timeline/shellbags` reports the BagMRU slot path, not a file system path.

## Packages

| Package | What it reads or does |
| --- | --- |
| [`sysinfo`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/sysinfo) | the version of Windows, the processor, the memory, the host |
| [`process`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/process) | the processes, their handles, modules, memory, command lines and control |
| [`process/memscan`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/process/memscan) | executable memory outside the modules of a process and the hooks in them |
| [`file`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/file) | the times, attributes, version information and hashes of files |
| [`security`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/security) | tokens, privileges, the accounts of SIDs and the signatures of files |
| [`registry`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/registry) | the registry, with both views of a 64-bit system |
| [`service`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/service) | the services and drivers of Windows |
| [`network`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/network) | the TCP and UDP endpoints, the interfaces and the filter platform |
| [`pefile`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/pefile) | the headers, exports and imports of PE files, on `debug/pe` |
| [`kernel`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/kernel) | the drivers and the object directories of the kernel |
| [`evtx`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/evtx) | the event logs, live and from `.evtx` files |
| [`dns`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/dns) | the cache of the resolver, whose table Windows does not document |
| [`task`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/task) | the scheduled tasks |
| [`wmi`](https://pkg.go.dev/github.com/kitsch-9527/wcorefx/wmi) | the classes of Windows Management Instrumentation |
| `timeline/*` | USB, BAM, UserAssist, LNK, Prefetch, Shimcache, Shellbags, Amcache and SRUM artifacts |

## Quick start

```go
package main

import (
	"fmt"
	"log"

	"github.com/kitsch-9527/wcorefx/process"
)

func main() {
	entries, err := process.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range entries {
		fmt.Printf("%6d %s\n", entry.PID, entry.Name)
	}
}
```

The directories [`examples/sysinfo`](examples/sysinfo) and
[`examples/processes`](examples/processes) hold programs that print what their
packages report.

## Build targets

```
GOOS=windows GOARCH=386    // primary: one binary for 32-bit Windows and for
                           // WoW64 on 64-bit Windows
GOOS=windows GOARCH=amd64  // native 64-bit builds
```

A 32-bit binary reads a 64-bit process through the `NtWow64*` calls of the
ntdll of 64-bit Windows: its modules, its memory and its command line.

The module declares Go 1.20 in `go.mod` and requires `golang.org/x/sys`
v0.30.0, the last release of that module whose `go.mod` accepts Go 1.20, so
the community `go1.20-nt51` toolchain of
[BieHDC/go-backports](https://github.com/BieHDC/go-backports) builds it for
Windows XP as it is. The official Go toolchain 1.20 and later build it too;
programs of the official Go toolchain do not run on Windows XP.

## Supported versions of Windows

- Windows Vista and later: every package.
- Windows XP: the packages whose calls exist there, built with the community
  toolchain. A call that the version lacks returns an error that matches
  `ErrUnsupported` of its package instead of crashing.
- Windows 7: the timeline packages that read the artifacts that it wrote
  (USB, UserAssist, Shellbags, LNK, Prefetch and Shimcache); BAM needs
  Windows 10 1809, and Amcache and SRUM need Windows 8.

CI runs the tests on Windows Server 2025 for 386 and amd64, with the race
detector on amd64.

## Version

`v1.1.0` restructures the module. The package names, the API and the
implementation differ from `v0.x`, and the earlier tags are withdrawn:
neither their code nor the README that describes them applies.

See [CHANGELOG.md](CHANGELOG.md) for the API changes and the defects that this
version fixes.

## Security

The parsers of PE files, LNK files, Prefetch files and Shimcache blobs treat
their input as hostile: they cap the counts that a file records, check the
offsets against its size and bound their loops. Each has a fuzz target.

Report a vulnerability as [SECURITY.md](SECURITY.md) describes, not in a
public issue.

## License

MIT, as [LICENSE](LICENSE) states.

---

# wcorefx（中文）

用 Go 编写 Windows 系统编程：标准库没有覆盖的那部分 Windows API，按标准库和
[`golang.org/x/sys/windows`](https://pkg.go.dev/golang.org/x/sys/windows) 的写法实现。

## 定位

这是一组小包，每个回答一个关于 Windows 机器的问题：运行的是哪个版本、哪些进程和
服务在运行、哪个进程占着某个文件、内核加载了哪些驱动、事件日志记录了什么、取证
痕迹说明了什么程序运行过。

各包遵循标准库的约定：

- 可能失败的系统调用都返回 `error`，错误信息为英文小写并说明失败的操作；
- 持有句柄的导出类型实现 `io.Closer`；
- 结果类型是本模块自己的结构体，而不是 Windows API 的结构体；
- 注释即 godoc，API 以 `go doc` 为准。

## 不是什么

它不是用来躲开终端防护的工具。早期版本带有混淆的 API 名、直接系统调用和 DLL
注入，`v1.1.0` 已删除；本库不会把代码加载进其他进程。

## 尚未实现

无法给出结果的调用会报告状态，而不是返回错误的数据：

- `dns.Cache` 在读到当前 Windows 版本的表布局之前返回 `ErrLayout`；
- `timeline/srum.Parse` 返回 `ErrUnsupported`，尚无 ESE 解析器；
- `timeline/amcache.Parse` 只读 live registry，不解析离线 `Amcache.hve`；
- `timeline/shimcache.ParseFromHive` 返回 `ErrUnsupported`；
- `timeline/shellbags` 返回 BagMRU 槽位路径，不是文件系统路径。

## 包一览

| 包 | 读取或执行的内容 |
| --- | --- |
| `sysinfo` | Windows 版本、处理器、内存、主机信息 |
| `process` | 进程、句柄、模块、内存、命令行与控制 |
| `process/memscan` | 模块之外的可执行内存与其中的钩子 |
| `file` | 文件时间、属性、版本信息、哈希 |
| `security` | 令牌、权限、SID 对应的账户、文件签名 |
| `registry` | 注册表，支持 64 位系统的两个视图 |
| `service` | Windows 的服务与驱动 |
| `network` | TCP/UDP 端点、网络接口、过滤平台 |
| `pefile` | 基于 `debug/pe` 的 PE 头、导出表、导入表 |
| `kernel` | 内核驱动与对象目录 |
| `evtx` | 事件日志，实时与 `.evtx` 文件 |
| `dns` | 解析器缓存（Windows 未公开其表结构） |
| `task` | 计划任务 |
| `wmi` | Windows Management Instrumentation 的类 |
| `timeline/*` | USB、BAM、UserAssist、LNK、Prefetch、Shimcache、Shellbags、Amcache、SRUM |

## 快速上手

```go
entries, err := process.List()
if err != nil {
    return err
}
for _, entry := range entries {
    fmt.Printf("%6d %s\n", entry.PID, entry.Name)
}
```

`examples/sysinfo` 与 `examples/processes` 是两个可以直接运行的小程序。

## 构建目标

```
GOOS=windows GOARCH=386    // 主要目标：一个 32 位二进制，既跑 32 位 Windows，
                           // 也在 64 位 Windows 的 WoW64 下运行
GOOS=windows GOARCH=amd64  // 原生 64 位
```

32 位进程通过 64 位 Windows ntdll 的 `NtWow64*` 调用读取 64 位进程的模块、内存和
命令行。

`go.mod` 声明 Go 1.20，并依赖 `golang.org/x/sys` v0.30.0（该模块最后一个接受
Go 1.20 的版本），因此社区的
[BieHDC/go-backports](https://github.com/BieHDC/go-backports) `go1.20-nt51`
工具链可直接为 Windows XP 构建。官方 Go 1.20 及以后的工具链也能构建；官方 Go
工具链生成的程序不能在 XP 上运行。

## 支持的 Windows 版本

- Windows Vista 及以后：全部包。
- Windows XP：用上述社区工具链构建后，调用在 XP 上存在的包；版本缺失的 API 返回
  可用 `errors.Is` 匹配该包 `ErrUnsupported` 的错误，而不是崩溃。
- Windows 7：读取它写下的痕迹的 timeline 包（USB、UserAssist、Shellbags、
  LNK、Prefetch、Shimcache）；BAM 需要 Windows 10 1809，Amcache 与 SRUM 需要
  Windows 8。

CI 在 Windows Server 2025 上运行 386 与 amd64 的测试，amd64 另开 race 检测。

## 版本

`v1.1.0` 重整了本模块：包名、API 和实现都与 `v0.x` 不同，早期 tag 作废，它们的
代码和描述它们的 README 都不再适用。API 变更与本版修复的缺陷见
[CHANGELOG.md](CHANGELOG.md)。

## 安全

PE、LNK、Prefetch 与 Shimcache 解析器把输入当作不可信数据：限制文件记录的数量、
校验偏移、限定循环，每个解析器都有 fuzz 目标。

漏洞请按 [SECURITY.md](SECURITY.md) 的方式报告，不要开公开 issue。

## 许可证

MIT，见 [LICENSE](LICENSE)。
