# 386 构建：Heaven's Gate 实现状态

> **最后更新：** 2026-06-05
> **参见：** [实现计划](superpowers/plans/2026-06-04-386-build-heavensgate.md)

## 概述

支持 wcorefx 以 `GOARCH=386 GOOS=windows` 构建，允许访问 32 位和 64 位进程数据。

**架构（三层）：**

```
第 1 层 — 汇编原语     internal/directsys/heavensgate_386.s
第 2 层 — 64 位 ntdll 解析器  internal/directsys/ntdll64_386.go
第 3 层 — Go 包装器           internal/directsys/mem64funcs_windows_386.go
                               ps/memscan/memscan64.go
```

## 实现状态

### ✅ 第 1 层：汇编原语（CET 安全，已通过测试）

| 函数 | 文件 | 状态 |
|----------|------|--------|
| `getTEB64()` | `heavensgate_386.s` | ✅ CET 安全 `jmp far [rsp]`，已通过测试 |
| `X64Call6()` | `heavensgate_386.s` | ✅ CET 安全 `jmp far [rsp]`，已编译 |

**关键修复：** 将 CET 不安全的 `call $+5; add [rsp],N; retf` 替换为 CET 安全的 `jmp far [rsp]`（`48 FF 2C 24`）。该指令从内存读取远指针而不与 CET 影子栈交互，避免 #CP 异常。

**重要限制：** X64Call6 不能调用真实的 64 位 ntdll 函数，因为原始的 `retf` 模式切换绕过了 WoW64 的 GS 段基址设置。x64 模式下的 GS 寄存器指向错误的 TEB，导致任何通过 GS 访问 TEB 的函数立即崩溃。这被 `65 48 8B 04 25`（`mov rax, gs:[...]`）字节序列证实。

### ✅ 第 2 层：64 位 ntdll 解析器（可用）

| 函数 | 文件 | 状态 |
|----------|------|--------|
| `getNTDLL64()` | `ntdll64_386.go` | ✅ 通过 `NtWow64*` API 通过测试 |
| `getProcAddress64()` | `ntdll64_386.go` | ✅ 通过 `NtWow64*` API 通过测试 |
| `readQword64()` / `readBuf64()` | `ntdll64_386.go` | ✅ 通过 `NtWow64ReadVirtualMemory64` 通过测试 |

所有功能已在 Windows 11 24H2（build 26220）上通过测试。

### ✅ 第 3 层：Go 包装器（已实现并测试）

| 项目 | 文件 | 状态 |
|------|------|--------|
| `MEMORY_BASIC_INFORMATION64` | `mem64funcs_windows_386.go` | ✅ 已定义 |
| `NtReadVirtualMemory64()` | `mem64funcs_windows_386.go` | ✅ 通过 `NtWow64ReadVirtualMemory64` 可用，已通过测试 |
| `NtQueryVirtualMemory64()` | `mem64funcs_windows_386.go` | ✅ 对地址 < 4 GB 回退到 32 位 API（通过 WoW64 调度），已通过测试 |
| `MemoryRegion64` | `ps/memscan/memscan64.go` | ✅ 已定义 |
| `is64BitProcess()` | `ps/memscan/memscan64.go` | ✅ 可用，通过 `ProcessWow64Information` 查询 |
| `scanRegions64()` | `ps/memscan/memscan64.go` | ✅ 在 386/WoW64 上通过测试（找到 265 个已提交区域） |

**设计决策：** 第 3 层避免在可能的情况下使用 Heaven's Gate，而是依靠官方的 WoW64 API（`NtWow64ReadVirtualMemory64`、`NtWow64QueryInformationProcess64`），这些 API 正确处理 32→64 位转换，包括 GS/TEB 设置。对于内存查询，32 位 `NtQueryVirtualMemory` 在 WoW64 下正确调度到 64 位内核，但仅支持低于 4 GB 的地址。

### ⚠️ 已知的预存 386 问题（非本实现引入）

`ps/memscan` 包中的这些失败是预存的结构体布局问题：

| 测试 | 原因 |
|------|------|
| `TestNewProcessScanner_Success` | `_MEMORY_BASIC_INFORMATION` 在 386 上包含 `PartitionId` 字段，导致所有字段错位 |
| `TestScanRegions_FindsRegionsInSelf` | `_OBJECT_ATTRIBUTES` 在 386 上有额外的填充，使其变为 32 字节而不是 24 字节 → `STATUS_INVALID_PARAMETER` |
| `TestReadRegion_ReadsFirstRegion` | 同上 |
| `TestReadProcessMemory_ReadsSelf` | 同上 |

这些需要具有条件构建标签的特定 386 结构体定义。

### ⚠️ Intel CET 影子栈不兼容（已修复）

通过 `jmp far [rsp]`（`FF /5` with REX.W `48` prefix）绕过。与传统的 `call $+5; add [rsp],N; retf` 模式不同，这不修改返回地址或与 CET 影子栈交互。

**CET 安全返回序列：**
```asm
call $+5              ; 将 RIP 推送到数据和影子栈
pop rax               ; RAX = RIP
add eax, 11           ; RAX += 11 → 指向 jmp far [rsp] 之后
push 0x23             ; 推送 CS=0x23（仅数据栈）
push rax              ; 推送返回 RIP（仅数据栈）
jmp far [rsp]         ; 从 [RSP] 读取 8+2=10 字节作为 [RIP][CS]，无影子栈
```

## 文件参考

### 核心实现

| 文件 | 用途 |
|------|---------|
| `internal/directsys/heavensgate_386.go` | Go 声明 |
| `internal/directsys/heavensgate_386.s` | CET 安全的 Plan 9 汇编，带 `jmp far [rsp]` |
| `internal/directsys/ntdll64_386.go` | 64 位 ntdll 解析器，使用 `NtWow64*` API |
| `internal/directsys/mem64funcs_windows_386.go` | `MEMORY_BASIC_INFORMATION64`、`NtQueryVirtualMemory64`、`NtReadVirtualMemory64` |
| `internal/directsys/directsys_windows_386.go` | 386 回退：`NtOpenProcess`、`NtClose` |
| `internal/directsys/heavensgate_test.go` | 所有 3 层的全面测试 |
| `ps/memscan/memscan64.go` | `MemoryRegion64`、`is64BitProcess()`、`scanRegions64()` |
| `ps/memscan/memscan64_test.go` | 针对 386 的 memscan64 测试 |
