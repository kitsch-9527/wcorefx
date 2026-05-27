# AV 误报规避指南

## 为什么 wcorefx 会触发 AV

`wcorefx` 是一个 Windows 系统内省库。部分合法功能与恶意软件常用技术重叠：

| 能力 | 恶意用途 | 合法用途 |
|------|---------|---------|
| `CreateRemoteThread` + `VirtualAllocEx` + `WriteProcessMemory` | DLL 注入 | 安全工具、EDR 代理 |
| `NtReadVirtualMemory` | 进程内存转储 | 调试器、进程信息工具 |
| `VirtualQueryEx` | 内存区域枚举 | 内存扫描器、取证工具 |

当这些 API 同时出现在二进制中时，AV 签名（如 `Backdoor/Meterpreter.ax`）可能误报。

## 防御架构

```
源码 → 子包隔离 → XOR 混淆 → direct syscall → C shell + Go DLL → PE 二进制
```

### 第 1 层：子包隔离

触发 AV 的代码被隔离到独立子包：

- `ps/inject/` — `CreateRemoteThread`, `VirtualAllocEx`, `WriteProcessMemory`
- `ps/memscan/` — `NtQueryVirtualMemory`, `NtReadVirtualMemory`（纯 Go，direct syscall）
- `ps/` — 仅安全的内省功能

### 第 2 层：XOR 混淆

`internal/winapi/` 中危险 API 的名称字符串用 XOR 加密，防止静态字符串匹配。变量名使用无语义缩写（如 `M1`、`dKernel32`）。

### 第 3 层：直接系统调用 (Direct Syscall)

`internal/directsys/` 提供两种直接 syscall 方式：

- **≤4 参数**：Plan 9 汇编直接执行 `SYSCALL` 指令，完全绕过 kernel32/ntdll
  - `NtOpenProcess`, `NtClose`
- **>4 参数**：通过 ntdll 函数指针调用，避免 kernel32 层 hook
  - `NtQueryVirtualMemory`, `NtReadVirtualMemory`

所有 syscall 都不依赖 `kernel32!ReadProcessMemory` 等易被 hook 的 Win32 API。

### 第 4 层：C Shell + Go DLL（分离加载）

最终分发形态（参见 `cliTools/memscan`）：

```
memscan_c.exe (C)           — 仅 kernel32 导入表，~45 KB
  └→ LoadLibrary("memscan_core.dll")  ← 运行时加载
       └→ Go DLL (~5 MB)   — 全部扫描逻辑，含 Go runtime 导入表
```

原理：
- C EXE 的导入表极干净（仅 `LoadLibraryA` + `GetProcAddress`），静态分析不会触发启发式
- Go DLL 的 Go runtime 特有导入表（`VirtualAlloc`、`CreateThread` 等）在运行时才加载，不在 EXE 的静态导入中
- DLL 内的扫描操作通过 direct syscall 实现，不调用 Win32 API

## 维护规范

### 添加新功能

- **安全内省** → `ps/`
- **内存扫描** → `ps/memscan/`（纯 Go，直接 syscall）
- **DLL/进程操作** → `ps/inject/`
- **最终分发** → 参考 `cliTools/memscan` 的 C shell + Go DLL 架构

### 在 internal/winapi 添加 Win32 API

1. 按风险分类：安全 / 中 / 高
2. 添加到对应 `*_procs.go` 文件
3. **中/高风险 API**：XOR 混淆 DLL 名和函数名字符串

### 在 internal/directsys 添加 syscall

- **≤4 参数**：在 `syscall_windows.s` 添加 Plan 9 汇编实现
- **>4 参数**：在 `directsys.go` 通过 ntdll 函数指针 + `syscall.SyscallN` 实现
- 同时添加 syscall number 解析到 `sysnum_windows.go`（或对应 init 函数）

## 运行测试

```powershell
# 安全包 — 直接运行
go test ./ps

# 内存扫描 — 使用辅助脚本避免 AV 拦截 temp 目录产物
.\tools\test-memscan.ps1

# 或手动两步运行：
go test -c -o memscan.test.exe .\ps\memscan\
.\memscan.test.exe -test.v

# 全部
go test ./ps/inject ./ps ./...
```

## 验证二进制安全性

```powershell
# 检查二进制中是否含高危字符串
Select-String -Path output.exe -Pattern @(
    "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory"
) -SimpleMatch
```

## C Shell + Go DLL 架构详解

### 原理

Go 编译的 PE 会引入 Go runtime 的 `VirtualAlloc`/`CreateThread` 等导入表特征。C 编译的 shell 导入表很干净（仅 `kernel32`）。

### 实现步骤

```
1. 编译 Go DLL（-buildmode=c-shared）
   go build -buildmode=c-shared -o memscan_core.dll ./dll
   → 产生 memscan_core.dll + memscan_core.h（CGo 导出头）

2. 编译 C shell（gcc）
   gcc -O2 -s -o memscan_c.exe cshell/main.c -lkernel32
   → 最小加载器，仅 ~45 KB

3. 运行
   memscan_c.exe --pid <PID>
   → C shell 运行时 LoadLibrary 加载 Go DLL
```

### DLL 导出

```go
//export RunScan
func RunScan(pid C.int) C.int {
    scanner, _ := memscan.NewProcessScanner(context.Background(), uint32(pid))
    defer scanner.Close()
    // ... 调用 DetectShellcode / AuditPermissions / DetectHooks
}
```

### 常见问题

> **为什么 C shell 本身不报毒？**

C shell 的导入表仅包含 `kernel32!LoadLibraryA` 和 `kernel32!GetProcAddress`。没有 `OpenProcess`、`ReadProcessMemory`、`VirtualAllocEx` 等敏感 API。

> **Go DLL 的导入表会触发 AV 吗？**

Go runtime 的 `VirtualAlloc`/`CreateThread` 等在 DLL 的导入表中，但 DLL 是运行时加载的，EXE 的静态分析不会看到这些导入。部分行为检测 AV 会监控 LoadLibrary 后的行为，因此 DLL 内部的扫描操作必须使用直接 syscall 避开。

> **为什么不直接把 C shell 和 Go DLL 合并？**

合并后 EXE 的导入表包含 Go runtime 所有条目（含敏感 API），静态分析即可触发启发式检测。分离加载利用了"静态分析只看 EXE 的导入表"这一局限。

## 如果仍然报毒

如果所有防御措施后仍有报毒：

1. **替换 ntdll 调用为纯汇编 SYSCALL** — 对于 >4 参数的 syscall，尝试修复 Plan 9 汇编的栈参数传递（当前已知 Windows 11 24H2/Insider Build 存在兼容性问题）
2. **数字签名** — 签名后提高信任等级
3. **提交误报报告** — 向 Microsoft Security Intelligence 提交
4. **添加 Defender 排除** — 管理员运行：

```powershell
.\tools\add-defender-exclusion.ps1
```

## 常见问题

> **`ps/memscan` 是纯 Go 还是需要 gcc？**

纯 Go，无需 gcc。所有扫描操作通过 `internal/directsys` 的直接 syscall 实现。CGo 曾用于绕过 Go 特有 `.text` 段签名，现已被纯 Go 替代（通过 ntdll 函数指针 + 汇编 syscall 的混合方案）。

> **直接 syscall 和 ntdll 调用有什么区别？**

| 方式 | 绕过 kernel32 | 绕过 ntdll hook | 兼容性 |
|------|:---:|:---:|:---:|
| 纯汇编 SYSCALL（≤4 参数） | ✅ | ✅ | 可靠 |
| 纯汇编 SYSCALL（>4 参数） | ✅ | ✅ | ⚠️ 特定 Windows 版本不稳定 |
| ntdll 函数指针调用 | ✅ | ❌ | 可靠 |

当前方案：≤4 参数用汇编 SYSCALL，>4 参数用 ntdll 函数指针，兼顾可靠性和绕过能力。

> **数字签名有用吗？**

有效。AV 引擎更信任已签名的二进制。所有分发的二进制都应签名。
