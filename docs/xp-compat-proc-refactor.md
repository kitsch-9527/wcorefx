# wcorefx XP 兼容改造：Proc 懒加载重构

> 版本：v1.0  
> 日期：2026-06-18  
> 目标：wcorefx 单方代码改造，使同一份代码在官方 Go 1.20 和 go1.20-nt51 下均可编译运行

---

## 目录

1. [改造范围](#1-改造范围)
2. [现状分析](#2-现状分析)
3. [重构方案](#3-重构方案)
4. [详细设计](#4-详细设计)
5. [受影响文件清单](#5-受影响文件清单)
6. [保留不变的代码](#6-保留不变的代码)
7. [风险与回退](#7-风险与回退)
8. [附录：测试计划](#8-附录测试计划)

---

## 1. 改造范围

### 1.1 核心问题

```
windows.NewLazySystemDLL(dll).NewProc(name).Addr()
```

`golang.org/x/sys/windows.NewLazySystemDLL` 内部调用 `LoadLibraryExW` 并传入 `LOAD_LIBRARY_SEARCH_SYSTEM32` 标志（值 `0x00000080`）。此标志在 Windows Vista 引入，XP 上此 API 不存在，导致 **崩溃而非可处理的 error**。

### 1.2 改造目标

| 目标 | 说明 |
|------|------|
| XP 兼容 | 编译出的二进制在 XP 上启动不崩溃，API 不存在时返回 error |
| 不影响现有构建 | 官方 Go 1.20 编译行为完全不变 |
| 无外部依赖新增 | 仅使用标准库 `syscall`，不新增 `go.mod` 依赖 |
| 零行为变化 | 正常 Win7+ 环境下，所有 API 调用行为与改造前一致 |
| 并发安全 | `sync.Once` 保证首次加载的线程安全性 |

### 1.3 不改的部分

| 模块 | 不改理由 |
|------|---------|
| `internal/directsys/*` | 直接系统调用（syscall/SYSCALL 指令），不经过 DLL loader |
| `ps/inject/*` | 注入使用 kernel32!LoadLibraryW，地址已硬编码或单独解析 |
| `internal/winapi/obfuscation.go` (xorStr) | 仅函数名字符串异或，无平台依赖 |
| `sec/crypt32.go`, `dns/dns.go` 中的 `windows.NewLazySystemDLL` 直接调用 | 会统一走 `Proc` 方式 |

---

## 2. 现状分析

### 2.1 当前 Proc 加载机制

```go
// internal/winapi/proc.go
type Proc struct {
    addr uintptr    // DLL 函数地址，初始化时立即解析
    conv Convention
}

func NewProc(dll, name string, conv ...Convention) *Proc {
    p := &Proc{
        addr: windows.NewLazySystemDLL(dll).NewProc(name).Addr(),
        //  ↑ 此处在 init 时间执行，一旦失败 → 整个进程崩溃
    }
    if len(conv) > 0 {
        p.conv = conv[0]
    }
    return p
}
```

所有 `var ProcXxx = NewProc(...)` 在包初始化时立即解析地址。

### 2.2 调用链时序

```
程序启动
  → main 包 init
    → collector 包 init (import wcorefx/svc, wcorefx/evtx, ...)
      → wcorefx 各个包 init
        → 全局 var 声明: var ProcXxx = NewProc("wevtapi.dll", "EvtQuery")
          → windows.NewLazySystemDLL("wevtapi.dll").NewProc("EvtQuery").Addr()
            → LoadLibraryExW("wevtapi.dll", ..., LOAD_LIBRARY_SEARCH_SYSTEM32)
              → XP 上: ERROR_PROC_NOT_FOUND → panic
```

改造后：

```
程序启动
  → 同上流程，但 var 声明只存 DLL 名 + 函数名
  → 实际命令触发 (net wfp)
    → wcorefx 相关函数调用
      → proc.Call() / proc.CallRet()
        → 首次: syscall.LoadLibrary + syscall.GetProcAddress
        → XP 上: 返回 error → 命令提示 "不支持"
```

### 2.3 调用统计

| 调用模式 | 计数 | 说明 |
|---------|------|------|
| `var Xxx = NewProc(...)` | ~80+ | 全局 init 声明 |
| `proc.Call(...)` | ~120+ | 函数调用 |
| `proc.CallRet(...)` | ~30+ | 带返回值的调用 |
| 直接 `syscall.Syscall` | ~10 | 少数绕过 Proc 的调用 |
| `windows.NewLazySystemDLL` 直接使用 | ~10 | 非 Proc 模式的调用 |

---

## 3. 重构方案

### 3.1 核心变更

`Proc` 结构体从"立即解析"改为"首次调用时懒加载"：

**Before:**
```go
type Proc struct {
    addr uintptr
    conv Convention
}

func NewProc(dll, name string, conv ...Convention) *Proc {
    p := &Proc{}
    p.addr = windows.NewLazySystemDLL(dll).NewProc(name).Addr()
    // 立即解析，失败=panic
    if len(conv) > 0 {
        p.conv = conv[0]
    }
    return p
}
```

**After:**
```go
type Proc struct {
    addr uintptr
    conv Convention

    // 懒加载字段（新增）
    dll       string
    name      string
    once      sync.Once
    loadErr   error
    // 注意：不保存 DLL 模块句柄。GetProcAddress 后即可卸载，
    // 但 LoadLibrary 会递增 DLL 引用计数，进程退出时 OS 自动卸载。
}

func NewProc(dll, name string, conv ...Convention) *Proc {
    p := &Proc{
        dll:  dll,
        name: name,
    }
    if len(conv) > 0 {
        p.conv = conv[0]
    }
    return p
}
```

### 3.2 加载逻辑

```go
func (p *Proc) load() error {
    p.once.Do(func() {
        h, err := syscall.LoadLibrary(p.dll)
        if err != nil {
            p.loadErr = fmt.Errorf("LoadLibrary(%s): %w", p.dll, err)
            return
        }
        addr, err := syscall.GetProcAddress(h, p.name)
        if err != nil {
            syscall.FreeLibrary(h)
            p.loadErr = fmt.Errorf("GetProcAddress(%s!%s): %w", p.dll, p.name, err)
            return
        }
        p.addr = addr
        // 不保存 handle：GetProcAddress 成功后 DLL 引用计数已递增，
        // 进程退出时 OS 自动卸载。如需主动卸载可加 handle 字段。
    })
    return p.loadErr
}
```

### 3.3 Call / CallRet 变更

简化：统一用 `SyscallN`，消除 switch 分支（已确认两个工具链都有 `SyscallN`，无需 build tag）。

```go
//go:noinline
func (p *Proc) call(args []uintptr) (uintptr, error) {
    if err := p.load(); err != nil {  // ★ 新增加载检查
        return 0, err
    }
    r1, _, e1 := syscall.SyscallN(p.addr, args...)
    switch p.conv {
    case ConvErrnoReturn:
        if r1 != 0 {
            return r1, syscall.Errno(r1)
        }
    case ConvNTSTATUS:
        if int32(r1) < 0 {
            return r1, syscall.Errno(r1)
        }
    case ConvHandleRet:
        if r1 == ^uintptr(0) {
            if e1 != 0 {
                return 0, e1
            }
            return 0, syscall.EINVAL
        }
    default: // ConvWin32
        if r1 == 0 {
            if e1 != 0 {
                return 0, e1
            }
            return 0, syscall.EINVAL
        }
    }
    return r1, nil
}
```

**变更总结：**
- `p.load()` 检查替换原有的 `p.addr` 直接使用
- `switch len(args)` 简化为一行 `syscall.SyscallN`

### 3.4 `load()` 的并发安全

`sync.Once` 保证：
1. 首次 `Call()` 时加载一次
2. 并发 `Call()` 不会重复加载
3. 加载失败后，`sync.Once` 记一次，后续 `Call()` 返回相同的 `loadErr`

---

## 4. 详细设计

### 4.1 `Proc` 结构体定义（最终）

```go
type Convention int

const (
    ConvWin32        Convention = iota
    ConvErrnoReturn
    ConvNTSTATUS
    ConvHandleRet
)

type Proc struct {
    addr  uintptr
    conv  Convention

    // 懒加载字段
    dll    string
    name   string
    once   sync.Once
    lerr   error
    // 注意：不保存 DLL 模块句柄，详见 §3.2 注释
}

// NewProc 创建一个懒加载的 Proc，首次调用时才解析 DLL 函数地址。
// conv 默认为 ConvWin32 省略时。
func NewProc(dll, name string, conv ...Convention) *Proc {
    p := &Proc{
        dll:  dll,
        name: name,
    }
    if len(conv) > 0 {
        p.conv = conv[0]
    }
    return p
}
```

### 4.2 ~~`Available()` — 已移除~~

> **设计决策：** 曾考虑增加 `Available()` 方法用于调用前检查。但 `Available()` 会触发 `sync.Once` 的 `load()`，一旦调用则状态不可逆——即使只是"检查一下"，后续 `Call()` 也会使用固定的 `loadErr`。为避免此毒副作用，**决定不暴露 `Available()`**。调用方统一通过 `Call()`/`CallRet()` 返回的 error 判断功能是否可用。

### 4.3 模块卸载

Proc 结构体**不保存 DLL 模块句柄**——`load()` 中调用 `syscall.GetProcAddress` 成功后，DLL 引用计数已递增，无需额外持有句柄。进程退出时 OS 自动卸载所有已加载的 DLL，不存在资源泄露风险。

如需主动卸载（未来考虑），可在 `Proc` 中增加 `handle syscall.Handle` 字段和 `Close()` 方法，但当前阶段**不实现**。

### 4.4 `NewProc` 向后兼容性

**原有行为（正常路径）：** `NewProc` → 立即解析 → panic on error  
**新行为：** `NewProc` → 存储 DLL/函数名 → `Call()` 时懒加载 → 返回 error

差异：

| 场景 | 原行为 | 新行为 |
|------|--------|--------|
| DLL 不存在 | init panic | Call 时返回 error |
| 函数不存在 | init panic | Call 时返回 error |
| 函数可正常加载 | 正常 | 正常（等价，仅延迟） |
| `call()` 接口 | `(uintptr, error)` | 不变 |
| `Call()` 接口 | `error` | 不变 |
| `CallRet()` 接口 | `(uintptr, error)` | 不变 |

### 4.5 `load()` 的副作用

`load()` 通过 `sync.Once` 执行，一旦成功则 `p.addr` 被赋值；一旦失败则 `p.lerr` 被赋值。两者都不可逆（`sync.Once` 会记录已执行，永远不会重试）。

这意味着：
- `Call()` 失败一次，后续所有 `Call()` 都会快速返回同一个 `loadErr`
- 这是有意设计——系统中的 DLL 地址不会改变，重试无意义

### 4.6 init-time 安全检查（可选）

所有 `var ProcXxx = NewProc(...)` 在 init 时间不再解析地址。如果需要**在开发/测试时尽早捕获拼写错误**，可以添加一个辅助函数：

```go
// init 时验证所有 proc 的 DLL 可加载（可选，仅测试用）
func ValidateProc(p *Proc) error {
    _, err := syscall.LoadLibrary(p.dll)
    return err
}
```

但此函数**不进入生产路径**，仅在测试中使用。

---

## 5. 受影响文件清单

### 5.1 核心改点

| 文件 | 改动 | 风险 |
|------|------|------|
| `internal/winapi/proc.go` | 重写 `Proc` 结构体 + `NewProc` + `call()` | 高：核心路径 |
| `internal/winapi/proc_test.go` | 新增懒加载测试用例 | 低：仅测试 |

### 5.2 需要检查的调用点

以下文件中的 `var Xxx = NewProc(...)` 声明**不需要修改源码**，但需要验证：

| 文件 | proc 数量 | 验证项 |
|------|-----------|--------|
| `internal/winapi/advapi32_procs.go` | 11 | 原测试 |
| `internal/winapi/kernel32_procs.go` | 11 | 原测试 |
| `internal/winapi/ntdll_procs.go` | 12 | 原测试 |
| `internal/winapi/psapi_procs.go` | 5 | 原测试 |
| `internal/winapi/setupapi_procs.go` | 5 | 原测试 |
| `internal/winapi/user32_procs.go` | 5 | 原测试 |
| `internal/winapi/iphlpapi_procs.go` | 7 | 原测试 |
| `internal/winapi/wevtapi_procs.go` | 24 | XP 上不调用即可 |
| `internal/winapi/fwpuclnt_procs.go` | 10 | XP 上不调用即可 |
| `internal/winapi/wtsapi32_procs.go` | 2 | 原测试 |
| `internal/winapi/dnsapi_procs.go` | 1 | XP 上不调用即可 |
| `internal/winapi/pdh_procs.go` | 5 | 原测试 |
| `internal/winapi/dbghelp_procs.go` | 1 | 原测试 |

**不需要改的行：** `var ProcXxx = NewProc(...)` — 签名不变，仅是加载时机推迟。

### 5.3 直接使用 `windows.NewLazySystemDLL` 的例外 — 全部迁移

以下文件直接使用 `golang.org/x/sys/windows.NewLazySystemDLL` 而非通过 `Proc`。**必须全部改为 `winapi.NewProc` 方式**，以实现单一加载路径、消除 `x/sys/windows` 依赖、统一错误处理：

| 文件 | 使用方式 | 迁移方案 |
|------|---------|---------|
| `internal/winapi/proc.go` | `NewProc` 内部实现 | ★ 替换为 `syscall.LoadLibrary` + `GetProcAddress` |
| `sec/crypt32.go` | `windows.NewLazySystemDLL("crypt32.dll").NewProc(...)` + 裸 `SyscallN` | → `winapi.NewProc` + `CallRet()`，**修复原来 `return nil` 不检查 error 的 bug** |
| `evtx/wevtapi.go` | `windows.NewLazySystemDLL("wevtapi.dll").Load()` | → `syscall.LoadLibrary` 内联实现 `IsAvailable()` |
| `ps/inject/inject.go` | `windows.NewLazySystemDLL("kernel32.dll").NewProc("LoadLibraryW").Addr()` | → `winapi.NewProc` + 新增导出的 `Addr()`（触发懒加载），因为注入需要函数地址作为数据传给 `CreateRemoteThread` |
| `cmd/386scan/main.go` | `windows.NewLazySystemDLL("kernel32.dll")` | → `winapi.NewProc` |

**`internal/directsys/*` 不改的理由：**
- 直接系统调用使用 `ntdll.dll` 的 NT API，通过 `//go:linkname` 或硬编码地址调用
- ntdll 在所有 Windows 版本上都有且退出前总被加载
- 此模块不经过 DLL loader，独立于 Proc 机制

### 5.4 `kernel32_mem_procs.go` 特殊处理

此文件使用 XOR 异或混淆函数名（反逆向），其中调用的是 `ReadProcessMemory` 等基础 kernel32 函数：

```go
// 使用 XOR 混淆函数名字符串
ProcReadProcessMemory = NewProc(dKernel32, xorStr([]byte{...}))
```

`xorStr` 返回 `string`，不影响懒加载——`NewProc` 的第二个参数 `name` 就是最终函数名。**此文件不需要修改。**

---

## 6. 保留不变的代码

### 6.1 `internal/winapi/errors.go`

```go
// 完全不涉及 proc 加载，纯 error 辅助函数
func WithProcName(err error, dll, name string) error { ... }
```

### 6.2 `internal/winapi/buffer.go`

```go
// 纯内存操作，不涉及 DLL 调用
type ByteBuffer struct { ... }
func NewBuffer(initialSize int) *ByteBuffer { ... }
```

### 6.3 `internal/directsys/*`

直接系统调用通过 `syscall.Syscall` 进入内核，不依赖用户态 DLL 加载。

### 6.4 `internal/winapi/sid.go` / `internal/winapi/path.go`

```go
// 纯数据结构 + 辅助函数，不涉及 DLL
func (s *SID) String() string { ... }
```

### 6.5 `proc_test.go` 中的 `NewProc` 调用

```go
p := NewProc("kernel32.dll", "GetCurrentProcess")
// 创建后立即调用 .CallRet()，会触发 load()
```

新行为下测试仍通过，因为 `kernel32.dll` 在所有 Windows 版本上都有。测试路径仅延迟到 `.CallRet()` 时才加载。

---

## 7. 风险与回退

### 7.1 风险矩阵

| 风险 | 概率 | 影响 | 缓解 |
|------|------|------|------|
| `load()` 性能开销（sync.Once + syscall） | 低 | 每次 load 约 10-50µs | 仅执行一次；全局 Proc 数量 ~80，总开销 < 4ms |
| `call()` 增加分支（load error check） | 中 | 每次 call 增加一次分支预测 | `load()` 成功后 `p.loadErr` 为 nil，分支预测命中率高 |
| 调用方对 `CallRet` error 处理不当 | 中 | XP 上 part of the command 返回意外 error | 审计现有调用方，确保 error 被正确处理 |
| `sync.Once` 不可重试 | 低 | 加载失败后不可恢复 | 这是有意设计——重试无用 |
| `synchronization.Once` 作 init 死锁 | 极低 | 在 `load()` 中递归调用 `Call()` | Code review 确保无此模式 |

### 7.2 回退方案

如果懒加载引入性能或稳定性问题，保留两套加载方式的切换点：

```go
// +build !xp_compat
func initProc(p *Proc) {
    // 旧方式：立即解析（默认，Win7+）
    p.addr = windows.NewLazySystemDLL(p.dll).NewProc(p.name).Addr()
}

// +build xp_compat
func initProc(p *Proc) {
    // 新方式：懒加载
}
```

但此方式引入 build tag 分支，与"通用修改"原则违背。**仅作为备选方案**，非预期需求。

---

## 8. 附录：测试计划

### 8.1 单元测试

| 测试用例 | 位置 | 覆盖 |
|---------|------|------|
| `TestNewProc_NoLoad` | `proc_test.go` | NewProc 不触发加载 |
| `TestProc_Call_TriggerLoad` | `proc_test.go` | Call 触发加载并成功 |
| `TestProc_CallRet_TriggerLoad` | `proc_test.go` | CallRet 触发加载并返回正确值 |
| `TestProc_LoadOnce` | `proc_test.go` | 多次 Call 仅加载一次 |
| `TestProc_LoadFail_DLLNotFound` | `proc_test.go` | `nonexistent.dll` → `LoadLibrary` 返回 error，Call 返回 error 而非 panic |
| `TestProc_LoadFail_FuncNotFound` | `proc_test.go` | `kernel32.dll!ThisFunctionDoesNotExist` → `GetProcAddress` 返回 error |
| `TestProc_ConvWin32` | 复用现有 | Win32 调用约定 |
| `TestProc_ConvErrnoReturn` | 复用现有 | ErrnoReturn 约定 |
| `TestProc_ConvNTSTATUS` | 复用现有 | NTSTATUS 约定 |
| `TestProc_ConvHandleRet` | 复用现有 | HandleRet 约定 |

### 8.2 回归测试（在 Win7+ 上跑）

```
go test ./internal/winapi/...       # 所有 proc 单元测试
go test ./...                       # wcorefx 全量测试
```

应全部 pass，因为：
- Win7+ 上所有 Proc 都能正常加载
- "延迟加载"在语义上等价于"立即加载"
- 所有 `Call()`/`CallRet()` 接口签名不变

### 8.3 XP 冒烟测试

在 XP VM 上手动测试：

```
# 基本功能
toolbox.exe drv list
toolbox.exe ps list
toolbox.exe reg enum HKLM\Software\Microsoft
toolbox.exe fs copy C:\test\src C:\test\dst
toolbox.exe event out C:\test\sys.evtx --log System

# Vista+ only 命令应返回友好错误
toolbox.exe dns cache     → "此命令在 Windows Vista 及以上版本可用"
toolbox.exe net wfp       → "此命令在 Windows Vista 及以上版本可用"
toolbox.exe net route     → "此命令在 Windows Vista 及以上版本可用"
```

### 8.4 性能基准

```go
func BenchmarkProc_Call(b *testing.B) {
    p := NewProc("kernel32.dll", "GetTickCount")
    for i := 0; i < b.N; i++ {
        p.CallRet()
    }
}
```

预期：改造前后性能在同一数量级（首次 `Call()` 多一次 `load()`，后续等价）。
