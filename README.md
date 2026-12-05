# WCoreFx - Windows Core Framework for Go

[![Go Version](https://img.shields.io/badge/Go-1.20+-blue.svg)](https://golang.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## 简介

WCoreFx —— Windows 系统核心框架库（Go）。"W" 代表 Windows，"Core" 对应核心，"Fx" 代表框架。

提供 Go 标准库之外的 Windows 系统 API 封装，涵盖系统信息、进程管理、安全权限、文件版本、网络端点、注册表操作、事件日志、取证时间线等多个领域。

> **构建要求**：纯 Go 编译，无需 gcc 或其他 C 编译器。
> 
> **单编译目标 `GOARCH=386`**：项目只编译 386 二进制，"build once, run everywhere"——从 Windows XP (32-bit) 到 Windows 11 (64-bit, WoW64) 均原生运行。在 WoW64 下通过 Heaven's Gate 和 `NtWow64*` API 访问 64 位进程数据（模块、内存、命令行等），详见 [docs/386-build-heavensgate-status.md](docs/386-build-heavensgate-status.md)。
> 
> **Windows XP 兼容**：使用 [BieHDC/go-backports](https://github.com/BieHDC/go-backports) 的 `go1.20-nt51` 工具链编译，产物可在 XP (NT 5.1) 上运行。DLL 函数通过 `internal/winapi/proc.go` 懒加载，XP 上不存在的 API（wevtapi、fwpuclnt 等）返回 error 而非崩溃。详见 [docs/xp-compat-proc-refactor.md](docs/xp-compat-proc-refactor.md)。
> 
> **AV 误报说明**：内存扫描 (`ps/memscan`) 和 DLL 注入 (`ps/inject`) 功能可能触发 Windows Defender 误报。详见 [docs/av-evasion-guide.md](docs/av-evasion-guide.md)。

## 包功能总览

| 包 | 功能领域 | 核心能力 |
|----|---------|---------|
| [os](#os--系统信息模块) | 系统信息 | 版本、用户、目录、环境变量、系统运行时间、CPU、内存、主机信息 |
| [ps](#ps--进程模块) | 进程管理 | 进程枚举、命令行、内存、时间、模块、令牌、I/O、suspend/resume、terminate、minidump、PPL、内存扫描¹、DLL 注入/卸载²、文件解锁 |
| [sec](#sec--安全模块) | 安全权限 | 管理员检测、令牌提权、权限调整、签名验证、SID 查询 |
| [fs](#fs--文件模块) | 文件信息 | 文件时间戳、版本资源、目录操作、SHA1 哈希、磁盘 I/O |
| [obj](#obj--对象模块) | 内核对象 | 设备驱动枚举、内核模块、对象目录、NT 路径转换 |
| [reg](#reg--注册表模块) | 注册表 | 路径检查、值读写、键枚举、子项管理（支持 HKLM/HKCU 等根键缩写） |
| [dns](#dns--dns-缓存模块) | DNS | DNS 缓存枚举（类型 A/AAAA 记录） |
| [svc](#svc--服务模块) | 服务管理 | 服务列表查询、状态检查、配置信息 |
| [task](#task--计划任务模块) | 计划任务 | 任务列表枚举、XML 解析 |
| [wmi](#wmi--wmi-查询模块) | WMI | WMI 连接、动态查询、结构化查询、预定义类型查询 |
| [netapi](#netapi--网络模块) | 网络 | TCP/UDP 端点查询、WFP 调用/过滤枚举、网络接口、ARP/路由、I/O 计数、NDIS 驱动枚举 |
| [pe](#pe--pe-解析模块) | PE 解析 | PE32/PE32+ 头部、节表、导入表、导出表 |
| [event](#event--事件类型模块) | 事件类型 | Windows Event Log XML 解析、SID 解析、WinMeta 元数据 |
| [evtx](#evtx--事件日志读取模块) | 事件读取 | 实时订阅、历史查询、日志通道枚举、书签、渲染 |
| [timeline](#timeline--取证时间线模块) | 取证时间线 | USB 设备历史、BAM、UserAssist、LNK 解析、Prefetch、ShimCache、ShellBags、AmCache、SRUM。最低 Windows 7 兼容 |

> ¹ 内存扫描相关功能位于 `ps/memscan` 子包（含 shellcode 检测、权限审计）。
> ² DLL 注入/卸载功能位于 `ps/inject` 子包。

---

## os — 系统信息模块

提供 Windows 操作系统版本、用户、目录、环境变量和运行状态信息。

```go
import "github.com/kitsch-9527/wcorefx/os"
```

| 函数 | 说明 |
|------|------|
| `Is64()` | 返回操作系统是否为 64 位 |
| `IsVistaUpper()` | 返回系统版本是否为 Vista 或更高 |
| `MajorVersion()` | 返回内核主版本号 |
| `MinorVersion()` | 返回内核副版本号 |
| `BuildNumber()` | 返回内核构建号 |
| `ReleaseID()` | 返回 Windows 发行标识符（如 "22H2"） |
| `VersionInfo()` | 返回人类可读的 Windows 版本字符串（如 "Windows 11"） |
| `CPUCount()` | 返回逻辑处理器数量 |
| `TickCount()` | 返回系统运行时间（毫秒） |
| `StartupTime()` | 返回系统启动时间 |
| `NetBiosName()` | 返回 NetBIOS 计算机名 |
| `HostName()` | 返回 DNS 主机名 |
| `UserName()` | 返回当前用户完整域名\用户名 |
| `SessionUserName(sessionID)` | 返回指定会话 ID 的用户名 |
| `WinDir()` | 返回 Windows 目录（如 C:\Windows） |
| `SystemDir()` | 返回系统目录（64 位系统返回 SysWOW64） |
| `System32Dir()` | 返回 System32 目录 |
| `Syswow64Dir()` | 返回 SysWOW64 目录 |
| `Getenv(name)` | 返回环境变量值（支持 %PATH% 展开） |
| `Environ()` | 返回全部环境变量（map[string]string） |
| `CPUModel()` | 返回 CPU 型号名称（如 "Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz"） |
| `TotalCPUTimes()` | 返回系统总 CPU 时间（User/System/Idle，秒） |
| `LogicalCPUCount()` | 返回逻辑 CPU 数量（支持 >64 处理器组） |
| `PhysicalCPUCount()` | 返回物理 CPU 核心数量 |
| `KernelArch()` | 返回内核架构（如 "x86_64"） |
| `GetCPUInfo()` | 返回 CPU 详细信息（型号/Core/线程/频率/架构） |
| `GetProcInfo()` | 返回当前进程的 CPU/架构信息缓存 |
| `Memory()` | 返回系统物理内存和虚拟内存信息（`MemoryInfo`：总量/可用/已用/使用率） |
| `GetSwapMemory()` | 返回系统交换内存信息（总量/可用/已用） |
| `GetExtendedMemory()` | 返回扩展内存信息（提交限制/提交总量） |
| `Drives()` | 返回所有逻辑驱动器信息（`DriveInfo`：盘符/类型/总空间/可用空间） |
| `GetHostInfo()` | 返回主机信息（平台/版本/架构/Uptime/HostID） |
| `NativeSystemInfo()` | 返回 `SYSTEM_INFO` 结构体 |
| `MemoryStatusEx()` | 返回 `MEMORYSTATUSEX` 结构体 |
| `GetSystemDefaultLocaleName()` | 返回系统默认区域设置名称 |
| `NativePathToDosPath(nativePath)` | 将 NT 原生路径转换为 DOS 路径（如 \SystemRoot → C:\Windows） |
| `DosErrorMsg(code)` | 返回 Windows 错误码对应的描述文本 |
| `Reboot()` | 重启系统（需 SE_SHUTDOWN_NAME 权限） |
| `Poweroff()` | 关闭系统（需 SE_SHUTDOWN_NAME 权限） |

---

## ps — 进程模块

提供进程枚举、查询和诊断信息（支持从 386/WoW64 读取 64 位进程数据）。

> **跨位数支持**：`Modules(pid)` 在 386 构建下自动回退到 64-bit PEB 链遍历（通过 `NtWow64QueryInformationProcess64` + `NtWow64ReadVirtualMemory64`），可枚举 64 位目标进程的全部模块。命令⾏、内存扫描等功能同样支持。

```go
import "github.com/kitsch-9527/wcorefx/ps"
```

| 函数 | 说明 |
|------|------|
| `List()` | 返回所有正在运行的进程快照 |
| `Find(name)` | 根据可执行文件名模糊匹配查找进程 |
| `Exists(pid)` | 检查进程是否存在（处理 pid%4 边缘情况） |
| `CommandLine(pid)` | 返回指定 PID 进程的命令行参数 |
| `MemoryInfo(pid)` | 返回进程内存计数器信息 |
| `Times(pid)` | 返回进程创建/退出/内核/用户时间 |
| `CPUTimes(pid)` | 返回进程 CPU 时间（CreateTime/ExitTime/KernelTime/UserTime） |
| `Path(pid)` | 返回进程可执行文件完整路径 |
| `User(pid)` | 返回进程所属域\用户名 |
| `ParentID(pid)` | 返回父进程 ID |
| `SessionID(pid)` | 返回进程所属会话 ID |
| `IsTerminated(pid)` | 检查进程是否已终止 |
| `IsConsoleLaunched()` | 检测当前进程是否在终端（控制台）中启动（非 GUI 双击） |
| `Modules(pid)` | 返回进程加载的模块列表 |
| `IOCounters(pid)` | 返回进程 I/O 计数器（读写操作/传输计数） |
| `Cwd(pid)` | 返回进程当前工作目录 |
| `Environment(pid)` | 返回进程环境变量列表 |
| `OpenFiles(pid)` | 枚举进程打开的文件句柄 |
| `Suspend(pid)` | 挂起进程 |
| `Resume(pid)` | 恢复进程 |
| `Terminate(pid, exitCode)` | 终止进程（不刷新缓冲区，立即结束） |
| `Kill(pid)` | 终止进程（exitCode=1 的快捷方式） |
| `MiniDump(pid, file, dumpType)` | 创建进程转储文件（支持 Normal/FullMemory/HandleData 等类型） |
| `ProtectionLevel(pid)` | 返回进程 PPL（Protected Process Light）保护级别 |
| `FindFileOwners(filePath)` | 查找所有持有指定文件句柄的进程 |
| `CloseHandle(pid, handleValue)` | 远程关闭指定进程中的句柄 |
| `ForceCloseFile(filePath)` | 关闭所有进程持有的指定文件句柄 |
| `Priority(pid)` | 返回进程优先级（Unix nice 值） |

新增类型：

- ProcessProtection — PPL 保护信息
- MiniDumpType — 转储类型
- FileOwnerEntry — 文件句柄持有者

内存扫描和 DLL 注入功能已移至独立子包：详见 [docs/package-hierarchy.md](docs/package-hierarchy.md)。

---

## sec — 安全模块

提供权限提升、令牌操作、数字签名验证等安全相关功能。

```go
import "github.com/kitsch-9527/wcorefx/sec"
```

| 函数 | 说明 |
|------|------|
| `IsAdmin()` | 检测当前进程是否以管理员权限运行 |
| `TokenElevation(procHandle)` | 获取指定进程的令牌提权状态 |
| `EnableDebugPrivilegeWin32()` | 使用 AdjustTokenPrivileges 启用 SeDebugPrivilege |
| `EnableDebugPrivilegeNative()` | 使用 RtlAdjustPrivilege 启用 SeDebugPrivilege |
| `DisableDebugPrivilegeWin32()` | 使用 AdjustTokenPrivileges 禁用 SeDebugPrivilege |
| `DisableDebugPrivilegeNative()` | 使用 RtlAdjustPrivilege 禁用 SeDebugPrivilege |
| `EnablePrivilege(name, number)` | 启用指定权限（名称或编号方式） |
| `DisablePrivilege(name, number)` | 禁用指定权限 |
| `GetProcessPrivileges(token)` | 获取指定令牌的所有权限列表 |
| `GetProcessPrivilegesByHandle(procHandle)` | 获取指定进程的所有权限列表 |
| `GetTokenAccountSIDs(type, count, sids)` | 获取令牌中 SID 对应的账户名列表 |
| `LookupSIDAccount(sid)` | 将 SID 解析为域名\账户名 |
| `LookupPrivilegeNameByLUID(luid)` | 将 LUID 权限值解析为权限名称 |
| `VerifyFileSignature(path)` | 验证文件的数字签名（WinVerifyTrust） |
| `GetDomainJoinInfo()` | 获取系统域加入状态信息 |
| `CheckTokenMembership(handle, sid)` | 检查令牌是否属于指定 SID 组 |
| `RtlAdjustPrivilege(privilege, enable, current)` | 通过 ntdll 原生 API 调整权限 |
| `FormatSIDAttributes(label, attr)` | 格式化 SID 属性标志为可读文本 |
| `FormatPrivilegeStatus(attr)` | 格式化权限属性标志为可读文本 |
| `FormatJoinStatus(status)` | 格式化域加入状态为可读文本 |

---

## fs — 文件模块

提供文件时间戳、版本资源信息、目录操作、文件哈希和磁盘 I/O 功能。

```go
import "github.com/kitsch-9527/wcorefx/fs"
```

| 函数 | 说明 |
|------|------|
| `CreateTime(path)` | 返回文件创建时间（Unix 时间戳） |
| `AccessTime(path)` | 返回文件最后访问时间（Unix 时间戳） |
| `ModifyTime(path)` | 返回文件最后修改时间（Unix 时间戳） |
| `CopyCreationTime(src, dst)` | 复制文件的创建时间（FILETIME 精度） |
| `GetAttrs(path)` | 返回文件 Windows 属性标志 |
| `SetAttrs(path, attrs)` | 设置文件 Windows 属性标志 |
| `VersionInfo(path)` | 返回文件版本字符串（major.minor.build.revision） |
| `Info(path, infoType, translation)` | 返回文件版本资源中指定的信息字段 |
| `Sha1(path)` | 返回文件 SHA1 散列值（40 字符十六进制） |
| `ListDir(path)` | 列出目录下所有条目（`DirEntry`：名称/路径/大小/修改时间） |
| `Volumes()` | 返回所有逻辑卷信息（名称/标签/类型/总大小/空闲大小） |
| `DirDel(path)` | 删除指定目录 |
| `Exists(path)` | 检查路径是否存在 |
| `EnsureDir(path)` | 确保目录存在，不存在则创建 |
| `ResetDir(path)` | 清空目录（删除后重建） |
| `GetDiskIOCounters(drive)` | 返回磁盘 I/O 计数器（读写字节/次数/时间） |

支持的版本信息类型（`InfoType`）：

- `FileDescription`、`CompanyName`、`OriginalFileName`
- `LegalCopyright`、`ProductName`、`ProductVersion`

---

## obj — 对象模块

提供内核对象查询功能。

```go
import "github.com/kitsch-9527/wcorefx/obj"
```

| 函数 | 说明 |
|------|------|
| `DriverList()` | 返回所有已加载设备驱动的基础地址列表 |
| `DriverName(driver)` | 返回指定驱动地址对应的驱动文件名 |
| `DriverPath(driver)` | 返回指定驱动地址对应的驱动文件路径 |
| `KernelModules()` | 返回所有已加载内核模块信息（地址/名称/路径/大小） |
| `ObjectDirectory(objectName)` | 列出 NT 对象目录下的所有条目 |
| `Devices()` | 枚举所有设备对象 |

---

## reg — 注册表模块

提供 Windows 注册表读写功能，支持所有标准根键缩写。

```go
import "github.com/kitsch-9527/wcorefx/reg"
```

支持的根键：`HKLM` / `HKCU` / `HKU` / `HKCR` / `HKCC`（含全称和缩写）

| 函数 | 说明 |
|------|------|
| `ParsePath(path)` | 解析注册表路径为根键和子键路径 |
| `CheckPath(path)` | 检查注册表路径是否存在 |
| `GetValue(path, key)` | 获取注册表指定路径下键的字符串值 |
| `SetString(path, key, value)` | 设置注册表字符串值 |
| `SetDWORD(path, key, value)` | 设置注册表 DWORD 值 |
| `EnumValues(path)` | 枚举注册表路径下所有值 |
| `EnumSubKeys(path)` | 枚举注册表路径下所有子项 |
| `CreateKey(path)` | 创建注册表键 |
| `DeleteKey(path)` | 删除注册表键 |
| `DeleteValue(path, key)` | 删除注册表键值 |
| `ExportToReg(path, writer)` | 导出注册表键及其所有子键/值为 .reg 文件格式（UTF-16 LE，与 reg.exe export 兼容） |

---

## dns — DNS 缓存模块

提供 Windows DNS 缓存信息查询功能。

```go
import "github.com/kitsch-9527/wcorefx/dns"
```

| 函数/类型 | 说明 |
|-----------|------|
| `DNSEntry` | DNS 缓存条目（名称/IP/类型/TTL） |
| `Cache()` | 返回当前 DNS 缓存内容（A 和 AAAA 记录） |

---

## netapi — 网络模块

提供 TCP/UDP 端点查询、Windows Filtering Platform 枚举、网络接口和路由信息。

```go
import "github.com/kitsch-9527/wcorefx/netapi"
```

| 函数 | 说明 |
|------|------|
| `Tcp4Endpoints()` | 返回所有 IPv4 TCP 端点 |
| `Tcp6Endpoints()` | 返回所有 IPv6 TCP 端点 |
| `Udp4Endpoints()` | 返回所有 IPv4 UDP 端点 |
| `Udp6Endpoints()` | 返回所有 IPv6 UDP 端点 |
| `TCPState(state)` | 将 TCP 状态码转换为可读字符串 |
| `InetNtoa(addr)` | 将 uint32 网络字节序地址转为 IPv4 字符串 |
| `InetNtoa6(addr)` | 将 16 字节数组转为 IPv6 字符串 |
| `Ntohs(port)` | 将网络字节序端口转为主机字节序 |
| `Interfaces()` | 返回所有网络接口信息（IP/MAC/状态/速度） |
| `GetNetIOCounters()` | 返回每个网络接口的 I/O 计数器（字节/包/错误） |
| `ARP()` | 返回 ARP 缓存表 |
| `Route()` | 返回路由表 |
| `WfpCallouts(session)` | 枚举 WFP 标注（Callout） |
| `WfpFilters(session)` | 枚举 WFP 过滤规则 |
| `NewWfpSession()` | 创建 WFP 引擎会话 |

WFP 底层函数（`fwpuclnt.go`）：

- `FwpmEngineOpen/Close` — 打开/关闭 WFP 引擎会话
- `FwpmCalloutCreateEnumHandle/Enum/GetByKey` — 标注枚举与查询
- `FwpmFilterCreateEnumHandle/Enum/GetByKey` — 过滤规则枚举与查询
- `FwpmFreeMemory` — 释放 WFP 内存

新增 NDIS 枚举函数：

| 函数 | 说明 |
|------|------|
| `Miniports()` | 返回 NDIS 网卡小端口驱动列表 |
| `Protocols()` | 返回 NDIS 协议驱动列表（TCP/IP 等） |
| `NDISDrivers()` | 返回所有已加载的 NDIS 相关驱动分类结果 |

| 类型 | 说明 |
|------|------|
| `NDISDriver` | NDIS 驱动信息（Name/DisplayName/Type/ServiceName/Bindings） |
| `NDISType` | NDIS 驱动类型枚举（Miniport/Protocol/Filter/Unknown） |

---

## pe — PE 解析模块

提供 PE32/PE32+ 可执行文件格式解析（纯格式解析，不依赖 Windows API，支持跨平台编译）。

```go
import "github.com/kitsch-9527/wcorefx/pe"
```

| 函数/方法 | 说明 |
|-----------|------|
| `Open(path)` | 打开 PE 文件并解析头部（验证 MZ + PE 签名） |
| `OpenReader(r)` | 从 `io.ReadSeeker` 解析 PE 文件 |
| `PEFile.RVAtoOffset(rva)` | 将 RVA 转换为文件偏移 |
| `PEFile.Imports()` | 解析导入表（DLL 名 + 导入函数/序号） |
| `PEFile.Exports()` | 解析导出表（函数名 + 序号 + 地址） |
| `PEFile.Sections()` | 返回节表 |

| 类型 | 说明 |
|------|------|
| `PEFile` | PE 文件类型（DosHeader/FileHeader/Is64/OptionalHeader64/Sections） |
| `ImportDescriptor` | 导入描述（DllName + []ImportedFunction） |
| `ImportedFunction` | 导入函数（Name + Ordinal） |
| `ExportDirectory` | 导出目录（DllName + Base + []ExportedFunction） |
| `ExportedFunction` | 导出函数（Name + Ordinal + Address） |

---

## svc — 服务模块

提供 Windows 服务枚举和信息查询功能。

```go
import "github.com/kitsch-9527/wcorefx/svc"
```

| 函数 | 说明 |
|------|------|
| `List()` | 返回所有正在运行的服务列表（名称/状态/PID/启动类型/账户/镜像路径/服务类型） |
| `Status(name)` | 返回指定服务的当前状态 |
| `Config(name)` | 返回指定服务的配置信息（启动类型/账户/镜像路径/服务类型） |

| 类型 | 说明 |
|------|------|
| `ServiceInfo` | 服务信息结构体（Name/DisplayName/Status/PID/StartType/Account/ImagePath/ServiceType） |

---

## task — 计划任务模块

提供 Windows 计划任务枚举和 XML 解析功能。

```go
import "github.com/kitsch-9527/wcorefx/task"
```

| 函数 | 说明 |
|------|------|
| `List()` | 枚举系统所有计划任务（名称/启用状态/命令/参数/作者/账户） |
| `ListFrom(dir)` | 枚举指定目录下的所有计划任务 |
| `ParseXML(data)` | 解析任务 XML 字节数据为 `TaskInfo` |

| 类型 | 说明 |
|------|------|
| `TaskInfo` | 计划任务信息（Name/Path/Enabled/Command/Arguments/Author/UserId） |

---

## wmi — WMI 查询模块

提供 Windows Management Instrumentation 查询功能，支持动态结果和结构化映射。

```go
import "github.com/kitsch-9527/wcorefx/wmi"
```

| 函数/方法 | 说明 |
|-----------|------|
| `Connect(namespace...)` | 建立 WMI 连接会话（默认 root\cimv2） |
| `Session.Close()` | 关闭 WMI 连接并释放 COM 资源 |
| `Session.Query(wql)` | 执行 WQL 查询，返回动态 `QueryResult`（列名 + 行数据） |
| `Session.QueryStruct(wql, dest)` | 执行 WQL 查询并映射到结构体切片（支持 `wmi` 标签） |
| `Session.QueryBIOS()` | 查询 `Win32_BIOS` → `[]BIOS` |
| `Session.QueryComputerSystem()` | 查询 `Win32_ComputerSystem` → `[]ComputerSystem` |
| `Session.QueryProcessor()` | 查询 `Win32_Processor` → `[]Processor` |
| `Session.QueryPhysicalMemory()` | 查询 `Win32_PhysicalMemory` → `[]PhysicalMemory` |
| `Session.QueryDiskDrive()` | 查询 `Win32_DiskDrive` → `[]DiskDrive` |
| `Session.QueryLogicalDisk()` | 查询 `Win32_LogicalDisk` → `[]LogicalDisk` |
| `Session.QueryNetworkAdapter()` | 查询 `Win32_NetworkAdapter` → `[]NetworkAdapter` |
| `Session.QueryOperatingSystem()` | 查询 `Win32_OperatingSystem` → `[]OperatingSystem` |
| `Session.QueryVideoController()` | 查询 `Win32_VideoController` → `[]VideoController` |

支持的 WMI 类型：`BIOS`、`ComputerSystem`、`Processor`、`PhysicalMemory`、
`DiskDrive`、`LogicalDisk`、`NetworkAdapter`、`OperatingSystem`、`VideoController`

---

## event — 事件类型模块

提供 Windows Event Log XML 解析、SID 解析和元数据映射（WinMeta）。

```go
import "github.com/kitsch-9527/wcorefx/event"
```

| 类型 | 说明 |
|------|------|
| `Event` | 事件完整结构，包含 System/EventData/RenderingInfo 等 |
| `Record` | `Event` 包装，附加 API 来源和原始 XML |
| `Provider` | 事件提供商标识（Name + GUID） |
| `Execution` | 进程 ID、线程 ID、会话 ID 等执行上下文 |
| `SID` / `SIDType` | 安全标识符及其类型枚举 |
| `WinMeta` | 事件元数据（Keywords/Opcodes/Levels/Tasks）映射 |

| 函数 | 说明 |
|------|------|
| `UnmarshalXML(rawXML)` | 解析原始 XML 为 `Event` 结构体 |
| `EnrichRawValuesWithNames(meta, event)` | 将原始值（KeywordsRaw/LevelRaw 等）填充为人可读名称 |
| `PopulateAccount(sid)` | 通过系统查找填充 SID 的账户名和类型 |
| `RemoveWindowsLineEndings(s)` | 将 CRLF 替换为 LF 并去除尾部换行 |
| `Format(records, fn)` | 将 `Record` 列表格式化为精简输出结构 |

等级原值映射（LevelRaw → Level）：0=Information、1=Critical、2=Error、3=Warning、4=Information、5=Verbose

---

## evtx — 事件日志读取模块

提供 Windows Event Log 的实时订阅、历史查询、日志通道枚举和 XML 渲染。

```go
import "github.com/kitsch-9527/wcorefx/evtx"
```

| 函数 | 说明 |
|------|------|
| `NewReader(target, eventID)` | 创建事件日志读取器（支持通道名或 .evtx 文件） |
| `Reader.Open(recordNumber)` | 打开日志开始读取 |
| `Reader.Read()` | 读取一批事件记录 |
| `Reader.Close()` | 关闭读取器 |
| `GetEvents(target, eventID)` | 一次性查询获取事件记录列表 |
| `Subscribe(session, signal, path, query, bookmark, flags)` | 实时订阅事件日志 |
| `EventHandles(subscription, max)` | 从订阅中获取事件句柄 |
| `RenderEventXML(eventHandle, buf, out)` | 将事件句柄渲染为 XML |
| `RenderEvent(eventHandle, lang, buf, out)` | 使用指定语言渲染事件 |
| `FormatEventString(flag, handle, ...)` | 格式化事件消息字符串 |
| `IsAvailable()` | 检测 wevtapi 是否可用 |
| `EvtQuery(session, path, query, flags)` | 执行事件日志查询 |
| `EvtOpenLog(session, path, flags)` | 打开事件日志 |
| `Channels()` | 枚举所有事件日志通道 |
| `Publishers()` | 枚举所有事件发布者 |
| `OpenPublisherMetadata(session, name, lang)` | 打开发布者元数据 |
| `CreateBookmarkFromXML(xml)` | 从 XML 创建书签 |
| `CreateRenderContext(paths, flag)` | 创建渲染上下文 |
| `NewByteBuffer(initialSize)` | 创建动态字节缓冲区（用于渲染） |
| `EvtVariantData(variant, buf)` | 将 `EvtVariant` 解析为 Go 类型 |

支持的查询标志：`EvtQueryReverseDirection`、`EvtQueryTolerateQueryErrors` 等
支持的订阅标志：`EvtSubscribeToFutureEvents`、`EvtSubscribeStartAtOldestRecord`、`EvtSubscribeStartAfterBookmark` 等

---

## timeline — 取证时间线模块

Windows 系统取证时间线相关数据提取，涵盖 USB 设备历史、程序执行记录、文件访问痕迹等。

```go
import "github.com/kitsch-9527/wcorefx/timeline/..."
```

### timeline/usb — USB 设备历史

枚举系统 USB 设备及 USB 存储设备历史记录（来源于注册表）。

```go
import "github.com/kitsch-9527/wcorefx/timeline/usb"
```

| 函数 | 说明 |
|------|------|
| `EnumDevices()` | 枚举所有 USB 设备（硬件 ID、兼容 ID、驱动、ClassGUID） |
| `EnumStorage()` | 枚举 USB 存储设备（序列号、厂商、产品、版本） |

| 类型 | 说明 |
|------|------|
| `Device` | USB 设备信息（HardwareID/CompatibleIDs/Service/ClassGUID/DriverDate/DriverVersion） |
| `Storage` | USB 存储设备（Serial/Vendor/Product/Version/ParentPrefix） |

---

### timeline/bam — BAM/DAM 执行记录

读取注册表中 Background Activity Moderator (BAM) 或 Desktop Activity Moderator (DAM) 记录的程序执行时间线。

> **最低版本**：Windows 10 1809+。在更低版本上调用返回明确的错误提示。

```go
import "github.com/kitsch-9527/wcorefx/timeline/bam"
```

| 函数 | 说明 |
|------|------|
| `ParseFromSystem()` | 从注册表读取 BAM/DAM 执行记录（自动回退 DAM） |

| 类型 | 说明 |
|------|------|
| `Entry` | BAM 条目（PID/Path/LastExecutionTime/OwnerSID） |

---

### timeline/userassist — UserAssist

解析注册表中 UserAssist 的 GUI 程序执行计数和时间信息。

```go
import "github.com/kitsch-9527/wcorefx/timeline/userassist"
```

| 函数 | 说明 |
|------|------|
| `ParseCurrentUser()` | 解析 HKEY_CURRENT_USER 下的 UserAssist 条目 |
| `Parse(key)` | 在指定根键下枚举所有 UserAssist GUID 子键 |

| 类型 | 说明 |
|------|------|
| `Entry` | UserAssist 条目（GUID/ProgramName/RawName/RunCount/LastRun/FocusCount/FocusTime） |

---

### timeline/lnk — LNK 快捷方式解析

解析 Windows .lnk 快捷方式文件，提取目标路径、参数、时间戳、卷序列号等信息。

```go
import "github.com/kitsch-9527/wcorefx/timeline/lnk"
```

| 函数 | 说明 |
|------|------|
| `Parse(path)` | 解析单个 .lnk 文件 |
| `ParseDir(dir)` | 解析目录中所有 .lnk 文件（跳过不可解析条目） |

| 类型 | 说明 |
|------|------|
| `Info` | LNK 信息（TargetPath/Arguments/WorkingDir/MachineID/VolumeSerial/时间戳等） |

---

### timeline/prefetch — Prefetch 解析

解析 Windows Prefetch (.pf) 文件，提取程序执行历史和运行计数。支持 PF30（Windows 10+）和 PF10（Windows 7/8/8.1）格式。

```go
import "github.com/kitsch-9527/wcorefx/timeline/prefetch"
```

| 函数 | 说明 |
|------|------|
| `ParseFile(path)` | 解析单个 .pf 文件 |
| `ParseDir(dir)` | 解析目录中所有 .pf 文件 |
| `ParseSystem()` | 从 %WINDIR%\Prefetch 读取所有 .pf 文件 |

| 类型 | 说明 |
|------|------|
| `Info` | Prefetch 信息（Executable/RunCount/LastRun/Created/Path/FilesCount） |

---

### timeline/shimcache — ShimCache (AppCompatCache)

从注册表读取 ShimCache（应用程序兼容性缓存）条目，记录已执行程序的文件路径和最后修改时间。支持 Windows 10+（32 字节间接指针）、Windows 7/Vista（552 字节内联路径）和 Windows 8/8.1（528 字节内联路径）格式。

```go
import "github.com/kitsch-9527/wcorefx/timeline/shimcache"
```

| 函数 | 说明 |
|------|------|
| `ParseFromSystem()` | 从注册表读取 ShimCache（支持 Win10 32 字节、Win7/Vista 552 字节和 Win8/8.1 528 字节格式，自动探测） |
| `ParseFromHive(hivePath)` | 离线注册表配置单元解析（尚未实现） |

| 类型 | 说明 |
|------|------|
| `Entry` | ShimCache 条目（Path/LastModified） |

---

### timeline/shellbags — ShellBags (BagMRU)

从注册表 BagMRU 键中读取 ShellBags，还原用户在资源管理器中访问过的文件夹路径。

```go
import "github.com/kitsch-9527/wcorefx/timeline/shellbags"
```

| 函数 | 说明 |
|------|------|
| `ParseMru()` | 从 HKCU\Software\Microsoft\Windows\Shell\BagMRU 递归遍历解析 |

| 类型 | 说明 |
|------|------|
| `Entry` | ShellBag 条目（Path/Modified/Created/Accessed/Slot） |

---

### timeline/amcache — AmCache

从 AmCache.hive 注册表文件解析已安装/已执行程序记录。

> **最低版本**：Windows 8+。在更低版本上调用返回明确的错误提示。

```go
import "github.com/kitsch-9527/wcorefx/timeline/amcache"
```

| 函数 | 说明 |
|------|------|
| `Parse(hivePath)` | 从 AmCache.hive 读取文件执行记录 |

| 类型 | 说明 |
|------|------|
| `Entry` | AmCache 条目（Path/Name/Size/SHA1/时间戳/ProgramID） |

---

### timeline/srum — SRUM (System Resource Usage Monitor)

解析 SRUDB.dat 数据库中的系统资源使用记录（网络、能耗、应用使用情况）。当前为占位状态，实际 ESE 解析尚未实现。

> **最低版本**：Windows 8+（SRUDB.dat 在该版本首次引入）。在更低版本上调用返回明确的错误提示。

```go
import "github.com/kitsch-9527/wcorefx/timeline/srum"
```

| 函数 | 说明 |
|------|------|
| `Parse(dbPath)` | 解析 SRUDB.dat（占位，等待 ESE 引擎） |

| 类型 | 说明 |
|------|------|
| `NetworkUsage` | 网络使用记录（AppID/InterfaceGUID/BytesSent/BytesReceived/Timestamp） |
| `EnergyUsage` | 能耗使用记录（AppID/Energy/Timestamp） |
| `AppUsage` | 应用使用记录（AppID/UserID/Foreground/Background/Timestamp） |
| `DB` | SRUM 数据库容器（NetworkUsages/EnergyUsages/AppUsages） |

---

## 许可证

本项目采用 MIT 许可证 - 详见 [LICENSE](LICENSE) 文件。

