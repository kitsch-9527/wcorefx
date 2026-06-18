# 包层级指南

`wcorefx` 按风险等级组织 Windows 系统工具包。核心策略是将**安全的内省功能**与**可能触发 AV 的敏感功能**分离。

## 包结构

```
wcorefx/
├── ps/                          ← 安全进程内省
│   ├── process.go               进程列表、命令行
│   ├── env.go, cwd.go           环境变量、工作目录（读取 PEB）
│   ├── cpu.go, io.go            CPU / IO 计数器
│   ├── priority.go, threads.go  优先级、线程枚举
│   ├── openfiles.go             打开的文件句柄
│   ├── exists.go                进程存在性检查
│   ├── wow64.go, pebutil.go     WOW64 检测、PEB 工具
│   ├── peb_64bit.go, peb_32bit.go  PEB 读取（使用 NtReadVirtualMemory）
│   ├── kernel32.go, ntdll.go    Win32 辅助包装
│   ├── psapi.go, user32.go      额外 API 包装
│   ├── modules64.go             386：64-bit PEB 链遍历模块枚举
│   └── types.go                 共享类型
│
├── ps/memscan/                  ← 内存扫描（纯 Go，direct syscall）
│   ├── memscan.go               ScanRegions, ReadRegion, ReadProcessMemory
│   ├── anomaly.go               ProcessScanner — 权限审计、shellcode 检测、inline hook 检测
│   ├── memscan64.go             386：MemoryRegion64, scanRegions64, is64BitProcess
│   ├── memscan_structs_amd64.go amd64 结构体定义（含 PartitionId）
│   ├── memscan_structs_386.go   386 结构体定义（无 PartitionId，无对齐填充）
│   ├── memscan_test.go
│   └── anomaly_test.go
│
├── ps/inject/                   ← DLL 注入（高风险）
│   ├── inject.go                InjectDLL, UnloadDLL
│   └── inject_test.go
│
└── internal/
    ├── directsys/               ← 系统调用层（amd64 直接 SYSCALL / 386 ntdll 回退 / WoW64）
    │   ├── heavensgate_386.s    CET 安全汇编（jmp far [rsp]）
    │   ├── heavensgate_386.go   getTEB64, X64Call6 声明
    │   ├── ntdll64_386.go       64-bit ntdll 解析器（NtWow64* API）
    │   ├── mem64funcs_windows_386.go 64 位内存包装（NtReadVirtualMemory64 等）
    │   ├── directsys.go         通用层（通过 ntdll 函数指针）
    │   ├── directsys_amd64.go   amd64 NtOpenProcess/NtClose（直接 SYSCALL）
    │   ├── directsys_windows_386.go 386 回退（通过 ntdll 函数指针）
    │   ├── syscall_windows.s    amd64/arm64 直接 SYSCALL 汇编
    │   └── sysnum_windows.go    amd64/arm64 系统调用号
    │
    └── winapi/                  ← Win32 函数声明
        ├── kernel32_procs.go        安全 API 仅
        ├── kernel32_mem_procs.go    VirtualQueryEx（XOR 混淆）
        ├── kernel32_inject_procs.go VirtualAllocEx, CreateRemoteThread 等（XOR 混淆）
        ├── ntdll_procs.go           所有 ntdll 函数
        ├── advapi32_procs.go, ...
        ├── xor.go                   XOR 字符串解密工具
        └── proc.go                  NewProc, Proc 类型（sync.Once 懒加载，不 panic）
```

## 风险等级

| 等级 | 包 | 关键 API | AV 可能性 |
|------|------|---------|-----------|
| 安全 | `ps` | 进程列表、PEB 读取、CPU/IO | 极低 |
| 中 | `ps/memscan` | `NtQueryVirtualMemory`, `NtReadVirtualMemory`（direct syscall） | 低 — 绕过 kernel32/ntdll 用户态 hook |
| 高 | `ps/inject` | `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` | 高 — 可能报毒 |

## 构建与测试

```bash
# 安全包 — 无需特殊处理
go test ./ps
go build ./ps

# 内存扫描 — 纯 Go。AV 可能拦截 temp 目录产物
# 使用辅助脚本安全构建运行：
.\tools\test-memscan.ps1
# 或手动：
go test -c -o memscan.test.exe ./ps/memscan && ./memscan.test.exe -test.v

# DLL 注入
go test ./ps/inject
go build ./ps/inject

# 386 交叉编译
# 需使用 go1.20-nt51 工具链：C:\Users\kitsch\sdk\go1.20-nt51\go
$env:GOROOT = "$env:USERPROFILE\sdk\go1.20-nt51\go"
& "$env:USERPROFILE\sdk\go1.20-nt51\go\bin\go.exe" build ./...
& "$env:USERPROFILE\sdk\go1.20-nt51\go\bin\go.exe" test ./...

# 全部（inject 和 memscan 的测试可能报毒）
go test ./ps/...
```

## 何时导入哪个包

| 需求 | 导入路径 |
|------|---------|
| 进程列表、环境变量、命令行 | `github.com/kitsch-9527/wcorefx/ps` |
| 内存区域扫描、shellcode 检测 | `github.com/kitsch-9527/wcorefx/ps/memscan` |
| DLL 注入 / 卸载 | `github.com/kitsch-9527/wcorefx/ps/inject` |

## 构建依赖

- **`ps/memscan`** 纯 Go，无需 gcc
- 所有包均为纯 Go

## 设计说明

**为什么用子包而不用构建标签？** Go 只编译显式导入或测试的包。将危险代码隔离到 `ps/inject` 和 `ps/memscan` 后，安全包 `ps` 的测试不会链接这些符号。

**为什么 `ps/memscan` 使用 direct syscall？** 通过 `internal/directsys` 的直接系统调用绕过 kernel32/ntdll 的用户态代码，避免 IAT 条目和用户态 API hook。≤4 参数的 syscall（`NtOpenProcess`、`NtClose`）由 Plan 9 汇编直接执行 `SYSCALL` 指令；>4 参数的 syscall（`NtQueryVirtualMemory`、`NtReadVirtualMemory`）通过 ntdll 函数指针调用以兼顾兼容性。

**为什么 `peb_64bit.go` 留在 `ps`？** 它用 `NtReadVirtualMemory` 读取 PEB，但单独一个 API 不会命中 Meterpreter 签名。移出会破坏进程信息功能（命令行、环境变量）。

**386/WoW64 交叉位数支持：** 项目支持 `GOARCH=386 GOOS=windows` 编译，产物在 64 位 Windows 的 WoW64 下运行。关键差异：

- `internal/directsys` 提供架构专用实现：amd64 用汇编直接 SYSCALL，386 用 ntdll 函数指针
- 模块枚举使用 `modules64.go` 中的 64-bit PEB 链遍历（通过 `NtWow64ReadVirtualMemory64`），绕过 `EnumProcessModulesEx` 的跨位数限制
- 内存读取使用 `NtWow64ReadVirtualMemory64` 支持 >4GB 地址
- `heavensgate_386.s` 使用 CET 安全的 `jmp far [rsp]` 进入 x64 模式
- 架构相关的 Windows 结构体定义在 `memscan_structs_{386,amd64}.go` 中分别维护
- **Windows XP 兼容**：使用 [BieHDC/go-backports](https://github.com/BieHDC/go-backports) 的 `go1.20-nt51` 工具链编译，产物可在 XP (NT 5.1) 上运行。DLL 函数通过 `internal/winapi/proc.go` 懒加载，XP 上不存在的 API 返回 error 而非崩溃。详见 [docs/xp-compat-proc-refactor.md](docs/xp-compat-proc-refactor.md)。
