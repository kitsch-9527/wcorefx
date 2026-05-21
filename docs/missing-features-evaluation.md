# Missing Features Evaluation (vs OpenArk)

> 评估日期: 2026-05-21
> 对比基准: OpenArk v2.0.0 (Anti-Rootkit for Windows)
> 项目: wcorefx (Go Windows Core Framework)
> 调研方式: 4 个并行 Agent 深度调研

## 评估说明

评估维度:
- **API 复杂度**: 调用所需 Windows API 的复杂程度 (低/中/高)
- **实现难度**: 在 Go 中实现的难度 (低/中/高)
- **用户态/内核态**: 完全 R3 / 需 R0 配合 / 混合
- **项目适配度**: 与 wcorefx 现有架构的契合程度 (1-5)
- **预估代码量**: 粗略估算
- **优先级**: P0(核心) / P1(重要) / P2(补充) / P3(工具类)

---

## 一、进程操控

### 1.1 创建进程 Dump (MiniDump)

| 维度 | 评估 |
|------|------|
| API | `MiniDumpWriteDump` (dbghelp.dll) |
| API 复杂度 | 低 — 单一 API |
| 实现难度 | 低 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 4 — `ps` 包扩展 |
| 预估代码量 | ~80 行 |
| 优先级 | **P1** |

**Agent 调研结论:**
- **DLL**: dbghelp.dll（Win10+ 内置在 System32）或 dbgcore.dll（受限 dump 类型）
- **权限**: 需 `SeDebugPrivilege`；PROCESS_QUERY_INFORMATION + PROCESS_VM_READ
- **架构**: 32 位进程无法 FullMemory dump 64 位进程（ERROR_NOT_SUPPORTED）；64 位可 dump 两者
- **Dump 类型**: MiniDumpNormal(0), WithFullMemory(2), WithHandleData(0x400), WithUnloadedModules(0x80) 等
- **已有 Go 参考**: `github.com/gentlemanautomation/minidump`, `github.com/9seconds/mad`
- **需新增文件**: `internal/winapi/dbghelp_procs.go` + `ps/dump.go`
- **新增 WinAPI**: `MiniDumpWriteDump` (1个)

### 1.2 DLL 注入

| 维度 | 评估 |
|------|------|
| API | `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` + `LoadLibraryW` |
| API 复杂度 | 中 — 多步组合 |
| 实现难度 | 中 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 3 — `ps` 包扩展 |
| 预估代码量 | ~150 行 |
| 优先级 | **P2** |

**Agent 调研结论:**
- **架构限制 (最重要)**: 64 位进程注入 32 位进程 → 失败；反之亦然。必须用 `Is32BitProcess()` (已存在) 做架构校验
- **权限**: `PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ` + SeDebugPrivilege（跨用户场景）
- **LoadLibraryW 地址**: 因 kernel32.dll 通常在所有进程加载地址相同，可直接用 `GetProcAddress` 获取。但不 100% 保证（ASLR per-process 罕见但存在）
- **内存泄漏风险**: VirtualAllocEx 分配的内存需 VirtualFreeEx 清理
- **线程泄漏风险**: CreateRemoteThread 返回的句柄需 CloseHandle
- **已有 Go 参考**: `github.com/EgeBalci/memeasy`, `github.com/ne0nd0g/go-shellcode`, `github.com/brimstone/GoInjection`
- **需新增文件**: `ps/inject.go`
- **新增 WinAPI**: `VirtualAllocEx`, `VirtualFreeEx`, `WriteProcessMemory`, `CreateRemoteThread` (4个)

### 1.3 DLL 卸载

| 维度 | 评估 |
|------|------|
| API | `CreateRemoteThread` + `FreeLibrary` / `LdrUnloadDll` |
| API 复杂度 | 中 |
| 实现难度 | 中 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 3 |
| 预估代码量 | ~100 行 |
| 优先级 | **P2** |

**Agent 调研结论:**
- 与 DLL 注入共享相同基础 API
- 需要目标进程中已加载 DLL 的 HMODULE（从 `ps.Modules()` 获取）
- `FreeLibrary` 作为远程线程入口点，地址获取方式同 `LoadLibraryW`
- 架构限制同 DLL 注入

### 1.4 进程终止 (TerminateProcess)

| 维度 | 评估 |
|------|------|
| API | `TerminateProcess` (kernel32.dll) |
| API 复杂度 | 低 — 单 API |
| 实现难度 | 低 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 5 — 与 `Suspend()`/`Resume()` 并列 |
| 预估代码量 | ~30 行 |
| 优先级 | **P0** |

**Agent 调研结论:**
- **权限**: 仅需 `PROCESS_TERMINATE` (0x0001)，通常需 SeDebugPrivilege 跨用户
- **跨架构**: 无限制，32/64 位任意组合均可
- **风险**: 不刷新缓冲区、不执行 DllMain(DETACH)、不写 MiniDump；终止系统关键进程会导致蓝屏
- **已有参考**: gopsutil `process.Kill()`, `os.Process.Kill()` 内部实现
- **需新增文件**: 追加到 `ps/control.go`
- **新增 WinAPI**: `TerminateProcess` (1个)

### 1.5 进程内存扫描

| 维度 | 评估 |
|------|------|
| API | `VirtualQueryEx` + `ReadProcessMemory` + 模式匹配 |
| API 复杂度 | 中 |
| 实现难度 | 中-高 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 2 |
| 预估代码量 | ~200 行 |
| 优先级 | **P2** |

**Agent 调研结论:**
- **MEMORY_BASIC_INFORMATION**: BaseAddress, AllocationBase, AllocationProtect, RegionSize, State(MEM_COMMIT/FREE/RESERVE), Protect(PAGE_READWRITE/GUARD 等), Type(IMAGE/MAPPED/PRIVATE)
- **需跳过**: MEM_FREE 区域、PAGE_GUARD 页面、PAGE_NOACCESS 页面
- **错误处理**: `ERROR_PARTIAL_COPY` (0x12B) 读取 AWE 区域时出现，需缩小读取粒度重试
- **模式匹配**: AOB 格式 `"48 8B ?? 05 ?? ?? ?? ??"` 需自定义通配符解析器；简单场景可用 `bytes.Index`
- **设计推荐**: 迭代器/回调模式 `ScanRegions(pid, fn)`，延迟读取区域数据
- **性能**: 每个 committed 区域一次 VirtualQueryEx 调用；建议最大 64KB 分块读取
- **结构体定义**: 放 `internal/nttypes`，新建 `MemoryBasicInformation`
- **新增 WinAPI**: `VirtualQueryEx`, `ReadProcessMemory` (或直接用已有的 `NtReadVirtualMemory`)

### 1.6 PPL (Protected Process Light) 级别读取

| 维度 | 评估 |
|------|------|
| API | `NtQueryInformationProcess` (ProcessProtectionInfo class=61) |
| API 复杂度 | 中 |
| 实现难度 | 中 |
| 用户态/内核态 | 完全 R3（信息源 R0，查询接口 R3） |
| 项目适配度 | 4 — 可扩展 `ps` 包 |
| 预估代码量 | ~70 行 |
| 优先级 | **P2** |

**Agent 调研结论:**
- **Win8.1+ 才支持**: Windows 7 及以下返回 STATUS_INVALID_INFO_CLASS
- **PS_PROTECTION**: Level(bit0-2: 0=None, 1=PPL, 2=PP) + Type(bit3: 0=None, 1=Protected) + Signer(bit4-7: None/Authenticode/CodeGen/Antimalware/Lsa/WinTcb 等 9 级)
- **权限**: 仅需 `PROCESS_QUERY_LIMITED_INFORMATION`；但某些 Win10 版本查询 PPL 进程可能被静默拦截
- **无保护进程返回 Level=0**（非错误）
- **无需新增 WinAPI**: `ProcNtQueryInformationProcess` 已存在
- **需新增文件**: `ps/protection.go`

---

## 二、内核信息查询 (R3 API)

### 2.1 系统热键枚举

| 维度 | 评估 |
|------|------|
| 可行性 | **R3 不可行** — 热键表完全在 win32k.sys 内核态管理 |
| 用户态/内核态 | 仅内核态可访问 |
| 优先级 | **暂不纳入** |

**Agent 调研结论:**
- 全局热键注册表 `gphkCache` 存储在 win32k.sys 的分页池中，R3 无任何 API 可遍历
- `NtUserQueryHotKey` 是 win32k 系统调用，仅 GUI 线程可用，且只能按 ID 查单个热键
- `NtQueryInformationAtom` 与热键无关（用于窗口消息/剪贴板原子表）
- 无任何纯 R3 工具能做到（OpenArk 也是通过内核驱动实现）
- **结论**: 不适合 wcorefx 纯 R3 库定位，标记为不可行

### 2.2 内核回调枚举

| 维度 | 评估 |
|------|------|
| 可行性 | **R3 不可行** — 回调数组在 ntoskrnl.exe 数据段中 |
| 用户态/内核态 | 仅内核态可访问 |
| 优先级 | **暂不纳入** |

**Agent 调研结论:**
- `PspLoadImageNotifyRoutine`, `PspCreateProcessNotifyRoutine` 等回调数组存储在 `ntoskrnl.exe` 的只读数据区
- NtQuerySystemInformation 没有暴露任何回调信息的 info class
- `\Callback` 对象目录（已可通过 `obj.ObjectDirectory` 枚举）是 `ExCreateCallback` 机制，与内核进程/线程/映像/注册表/对象回调完全不同
- 需内核驱动扫描 ntoskrnl.exe 特征码定位回调数组
- **结论**: 不适合 wcorefx，标记为不可行

### 2.3 IDT/SDT Hook 检测

| 维度 | 评估 |
|------|------|
| 可行性 | **R3 不可行** — 需内核驱动读取 IDTR/SDT |
| 用户态/内核态 | 仅内核态 |
| 优先级 | **暂不纳入** |

### 2.4 NDIS 驱动/协议枚举

| 维度 | 评估 |
|------|------|
| API | SetupAPI + 注册表 + `EnumDeviceDrivers` |
| API 复杂度 | 中 |
| 实现难度 | 中 |
| 用户态/内核态 | 完全 R3（部分信息受限） |
| 项目适配度 | 3 — 可扩展 `netapi` 和 `obj` 包 |
| 预估代码量 | ~200 行 |
| 优先级 | **P2** |

**Agent 调研结论:**
- **R3 可获取的信息**:
  - NDIS 网卡适配器: `GetAdaptersAddresses` (已存在 `netapi.Interfaces()`)
  - NDIS 小端口驱动: 注册表 `HKLM\...\Control\Class\{netguid}`
  - NDIS 协议驱动: 注册表 `HKLM\...\Services\*\Linkage` + Bind 项
  - NDIS 过滤器驱动: 注册表 `HKLM\...\Control\Network\{netguid}`
  - 所有加载驱动（按名称过滤）: `EnumDeviceDrivers` + `GetDeviceDriverBaseName` (已存在)
  - NDIS WMI 数据: `Win32_NetworkAdapter` (WMI 已存在)
- **R3 不可获取**: NDIS 内部绑定句柄、OID 请求状态、IM 驱动设备栈排序
- **推荐设计**: `netapi/ndis.go` 提供 `Miniports()`, `Protocols()`, `Filters()`, `NDISDrivers()`
- **需新增 WinAPI**: `SetupDiGetClassDevsW`, `SetupDiEnumDeviceInfo`, `SetupDiDestroyDeviceInfoList`, `SetupDiGetDeviceInstanceIdW`, `SetupDiGetDeviceRegistryPropertyW` (5个，setupapi.dll)

### 2.5 占用文件解锁

| 维度 | 评估 |
|------|------|
| API | `NtQuerySystemInformation` + `NtDuplicateObject` + `NtClose` |
| API 复杂度 | 高 |
| 实现难度 | 中-高 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 4 — 可利用现有 `ps.OpenFiles()` 基础设施 |
| 预估代码量 | ~150 行 |
| 优先级 | **P2** |

**Agent 调研结论:**
- **所有构建块已存在**: `ps.OpenFiles()` 做 Phase 1（定位句柄），`NtDuplicateObject` 已在 `ps/ntdll.go` 声明，`SeDebugPrivilege` 已在 `sec` 包
- **核心机制**: `NtDuplicateObject` 的 `DUPLICATE_CLOSE_SOURCE` (0x1) 标志位，在复制句柄到自身进程的同时原子性地关闭源进程中的句柄
- **权限**: 必须 `SeDebugPrivilege` + `PROCESS_DUP_HANDLE`
- **两个阶段**: Phase 1 遍历系统句柄表匹配文件路径（同 OpenFiles）；Phase 2 用 DUPLICATE_CLOSE_SOURCE 关闭句柄
- **风险与限制**:
  - 强制关闭句柄可能导致目标进程崩溃
  - TOCTOU 竞争条件：句柄可能在枚举和关闭之间被回收重用
  - PPL 进程不受影响
  - **必须实现 PID 黑名单**（禁止操作 System/PID 4、csrss.exe 等）
- **已有 Go 参考**: Sysinternals handle.exe `-c` 选项使用相同原理
- **无需新增 WinAPI**: 全部已声明
- **需新增文件**: `ps/unlock.go`，函数: `FindFileOwners()`, `CloseHandle()`, `ForceCloseFile()`

---

## 三、文件/PE 解析

### 3.1 PE 文件结构解析

| 维度 | 评估 |
|------|------|
| API | 纯格式解析 |
| API 复杂度 | 中 |
| 实现难度 | 中-高 |
| 用户态/内核态 | 完全 R3 |
| 项目适配度 | 4 — 新包 `pe/` |
| 预估代码量 | ~500 行 |
| 优先级 | **P1** |

**Agent 调研结论:**
- **纯格式解析，不依赖 Windows API** — 可在任何平台编译（无需 `//go:build windows`）
- **标准库参考**: `debug/pe`（Go 标准库，支持 DOS/NT 头、节表、导入导出，不支持资源/重定位/TLS）
- **第三方参考**: `github.com/nya3/pefile`（更完整），`github.com/gentlemanautomaton/pe`
- **推荐包结构**:
  ```
  pe/
    pe.go           - PEFile 类型, Open/OpenReader
    header.go       - 结构体定义
    import.go       - 导入表解析
    export.go       - 导出表解析
    resource.go     - 资源目录解析 (3级树: Type→ID/Name→Language)
    relocation.go   - 基址重定位
    debug.go        - 调试目录 (PDB 路径)
    tls.go          - TLS 目录 + 回调
    loadconfig.go   - 加载配置 (CFG/ASLR/DEP)
  ```
- **关键工具函数**: `RVAtoOffset(rva)` — 遍历节表将 RVA 转为文件偏移
- **边缘情况**: BSS 段零填充、安全目录是文件偏移而非 RVA、转发导出、序号导入、绑定导入、延迟导入、资源目录树复杂度、大型文件不可超过 4GB（格式限制）
- **目录优先级**: 导入导出(P1) > 重定位/调试/TLS/加载配置(P2) > 异常/安全/延迟导入/COM(P3)
- **与 `sec` 包集成**: PE 解析 + `sec.VerifyFileSignature()` 构成完整 PE 分析方案

### 3.2 ELF 文件结构解析

| 维度 | 评估 |
|------|------|
| 可行性 | 可行，纯格式解析 |
| 优先级 | **P3** — Windows 项目场景较少 |

---


## 最终优先级排序

| 优先级 | 功能 | 实现成本 | 依赖前置 |
|--------|------|---------|---------|
| **P0** | 进程终止 `TerminateProcess` | ~30 行, 1 个 WinAPI | 无 |
| **P1** | 进程 Dump `MiniDumpWriteDump` | ~80 行, 1 个 WinAPI | 无 |
| **P1** | PE 文件解析 | ~500 行, 无 WinAPI | 无 |
| **P2** | 占用文件解锁 | ~150 行, 无需新 WinAPI | 无 |
| **P2** | PPL 级别读取 | ~70 行, 无需新 WinAPI | 无 |
| **P2** | NDIS 驱动枚举 | ~200 行, 5 个 WinAPI | 无 |
| **P2** | DLL 注入 | ~150 行, 4 个 WinAPI | 无 |
| **P2** | DLL 卸载 | ~100 行, 0 个新 WinAPI | DLL 注入 |
| **P2** | 进程内存扫描 | ~200 行, 2 个 WinAPI | 无 |

**不可行 (暂不纳入)**:
- 系统热键枚举 — 需内核驱动
- 内核回调枚举 — 需内核驱动
- IDT/SDT 检测 — 需内核驱动
- ELF 解析 — Windows 场景少
- 文件捆绑器 — GUI/工具性质

---

## 各功能所需文件变更清单

| 功能 | 新增 WinAPI 文件 | 新增/修改包文件 | 新增 WinAPI 数量 |
|------|-----------------|----------------|-----------------|
| MiniDump | `internal/winapi/dbghelp_procs.go` | `ps/dump.go` | 1 |
| PE 解析 | 无需 | `pe/*.go` (新包) | 0 |
| TerminateProcess | 追加到 `kernel32_procs.go` | 追加到 `ps/control.go` | 1 |
| 文件解锁 | 无需（全部已声明） | `ps/unlock.go` | 0 |
| PPL 读取 | 无需（`NtQueryInformationProcess` 已声明） | `ps/protection.go` | 0 |
| NDIS 枚举 | `internal/winapi/setupapi_procs.go` | `netapi/ndis.go` | 5 |
| DLL 注入 | 追加到 `kernel32_procs.go` | `ps/inject.go` | 4 |
| DLL 卸载 | 追加到 `kernel32_procs.go` | 追加到 `ps/inject.go` | 0 |
| 内存扫描 | 追加到 `kernel32_procs.go` | `ps/memscan.go` | 2 |
| 热键枚举 | — | — | 不可行 |
| 内核回调 | — | — | 不可行 |
| IDT/SDT | — | — | 不可行 |

---

## 各功能的 Go 参考实现

| 功能 | Go 参考库 |
|------|----------|
| MiniDump | `github.com/gentlemanautomation/minidump`, `github.com/9seconds/mad` |
| DLL 注入 | `github.com/EgeBalci/memeasy`, `github.com/ne0nd0g/go-shellcode` |
| TerminateProcess | gopsutil `process.Kill()`, `os.Process.Kill()` |
| PE 解析 | Go 标准库 `debug/pe`, `github.com/nya3/pefile` |
| 文件解锁 | Sysinternals handle.exe `-c` (参考原理) |
