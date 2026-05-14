# 接口重构计划

> 2026-05-14
> 基于代码审计结果，迭代消除接口不一致

---

## 已完成基线

现有架构优化计划已完成：

| 项目 | 状态 |
|------|------|
| `internal/winapi` 基础设施 | ✅ `Proc` / `BufferStrategy` / `ErrInsufficientBuffer` |
| `netapi` 试点迁移 | ✅ `iphlpapi.go` / `fwpuclnt.go` / `network.go` |
| 全包 winapi.Proc 推广 | ✅ `obj` / `ps` / `sec` / `svc` / `dns` / `evtx` / `os` |
| 依赖链修复 (`ps → obj → os`) | ✅ 迁移到 `os/path.go` |
| event 包合并到 evtx | ✅ |
| `WfpSession` 模式 | ✅ |

以下 P0–P3 为新审计发现的遗留问题。

---

## P0 — 接口契约断裂

### P0-1: `wmi.Session.Close()` 缺少 error 返回

**文件:** `wmi/wmi.go:71`

```go
// 当前
func (s *Session) Close()        // 丢弃错误
// 目标
func (s *Session) Close() error  // 与其他包一致
```

**理由:** 所有其他包 `Close()` 返回 `error`，WMI 是唯一例外。阻断了泛型资源管理。

**改动:**
- `Close()` 返回值改为 `error`
- `Connect` 失败路径做 `cleanClose` 辅助函数统一释 resources
- 更新所有调用方（`wmi_test.go`）

### P0-2: 所有 Handle/Session 实现 `io.Closer`

| 类型 | 文件 | 当前签名 | 状态 |
|------|------|---------|------|
| `EvtHandle` | `evtx/wevtapi.go:23` | `Close() error` | 签名正确，缺接口 |
| `Bookmark` | `evtx/reader.go:277` | `Close() error` | 签名正确，缺接口 |
| `EvtObjectArrayPropertyHandle` | `evtx/wevtapi.go:238` | `Close() error` | 签名正确，缺接口 |
| `*WfpSession` | `netapi/wfp_session.go:34` | `Close() error` | 签名正确，缺接口 |
| `*Session` (WMI) | `wmi/wmi.go:71` | `Close()` | 需先改签名 |

**做法:** 每个类型加一行确认 `var _ io.Closer = (*T)(nil)`，编译期验证。

---

## P1 — 架构耦合与抽象绕过

### P1-1: 移除 `ps → os` 依赖

**已在基线中标记完成** — `NativePathToDosPath` 已迁移到 `os/path.go`。验证即可。

### P1-2: `os` 包迁移至 `winapi.Proc`

**文件:** `os/os.go` (多处)

当前 `os` 包绕过 `winapi.Proc`，直接调用 `windows.NewLazySystemDLL`：

```go
// 当前 — os.go:402
mod := windows.NewLazySystemDLL("ntdll.dll")
proc := mod.NewProc("RtlGetNtVersionNumbers")
proc.Call(...)
```

应改用 `winapi.NewProc`：

```go
// 目标
var procRtlGetNtVersionNumbers = winapi.NewProc("ntdll.dll", "RtlGetNtVersionNumbers")
```

**波及范围:** `os/kernel32.go`、`os/user32.go`、`os/wtsapi32.go` 共约 12 个 proc。

### P1-3: 审计 `%v` → `%w` 错误包装

**重点包:** `sec/security.go`（约 50% 的包装用 `%v`）

```go
// 当前 — 丢失错误链
return false, fmt.Errorf("OpenProcessToken failed: %v", err)
// 目标
return false, fmt.Errorf("OpenProcessToken failed: %w", err)
```

**做法:**
- `grep '%v", err'` 全库扫描
- 修复所有包装外部错误的 `%v` 为 `%w`
- 保留纯字符串 `%v` 的使用（非 error 参数）

### P1-4: `wmi.Connect` COM 初始化稳健性

**文件:** `wmi/wmi.go:29`

`Connect()` 调用 `CoInitializeEx`，但失败路径可能多次调用 `CoUninitialize`。引入 `cleanClose` 模式：

```go
func Connect(namespace ...string) (s *Session, err error) {
    if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
        return nil, fmt.Errorf("CoInitializeEx failed: %w", err)
    }
    defer func() {
        if err != nil {
            ole.CoUninitialize()
        }
    }()
    // ... 后续初始化
}
```

---

## P2 — 包级组织一致性

### P2-1: `sec` 包分离 proc 声明

**当前状态:** `security.go` (385 行) 混合了 proc 声明、结构体定义、业务逻辑和格式化函数。

`advapi32.go` / `ntdll.go` 已经分离了 proc，但业务逻辑仍在 `security.go` 中。建议进一步拆分：

```
sec/
├── advapi32.go      — Advapi32.dll proc + 结构体（已有）
├── ntdll.go         — ntdll.dll proc（已有）
├── security.go      — 公共 API（缩减后保留）
├── format.go        — 格式化函数（已有）
└── format_test.go   — 测试（已有）
```

将 `ElevationInfo`、`TokenGroupsAndPrivileges`、`NETSETUP_JOIN_STATUS` 等结构体定义移到 `advapi32.go`。`security.go` 只保留业务函数。

### P2-2: `ps` 包分离 proc 声明

```
ps/
├── ntdll.go         — ntdll.dll proc（已有）
├── psapi.go         — psapi.dll proc（已有）  
├── user32.go        — user32.dll proc（已有，若存在）
├── process.go       — 公共 API（保留业务逻辑）
├── threads.go       — 线程相关（已有）
└── process_test.go  — 测试（已有）
```

确认 `process.go` 不要内联 proc 声明。

---

## P3 — 代码健康

### P3-1: WFP 结构体添加 `ToGo()` 转换方法

**文件:** `netapi/fwpuclnt.go`、`netapi/wfp_session.go`

当前 `wfp_session.go` 硬编码 `FwpmCallout0` → `FwpmCallout` 映射：

```go
result = append(result, FwpmCallout{
    CalloutKey:  c.CalloutKey,
    Name:        windows.UTF16PtrToString(c.DisplayData.Name),
    ...
})
```

改为在 `fwpuclnt.go` 添加转换方法：

```go
func (c *FwpmCallout0) ToGo() FwpmCallout {
    return FwpmCallout{
        CalloutKey: c.CalloutKey,
        Name:       windows.UTF16PtrToString(c.DisplayData.Name),
        ...
    }
}
```

`FwpmFilter0.ToGo()` 同理。

### P3-2: `BufferStrategy` 推广到 `svc`

**文件:** `svc/service.go`

`EnumServicesStatusEx` 使用手动双调用模式，可改用 `BufferQuery`。

### P3-3: `NewProc` 签名

当前使用 `conv ...Convention` 变参。最小改动：加 `Convention` 类型文档说明零值即为 `ConvWin32`。不改签名。

---

## 实施顺序

```mermaid
gantt
    title 接口重构实施顺序
    dateFormat  YYYY-MM-DD
    section P0 接口契约
    wmi Close 改签名          :p0a, 1d
    io.Closer 编译期验证       :p0b, 0.5d
    section P1 架构
    os 迁移 winapi.Proc       :p1a, 1d
    %v→%w 审计修复            :p1b, 1d
    wmi COM 稳健性            :p1c, 0.5d
    section P2 组织
    sec 包拆分                :p2a, 1d
    ps 包确认                :p2b, 0.5d
    section P3 代码健康
    ToGo() 转换方法           :p3a, 0.5d
    BufferStrategy 推广       :p3b, 0.5d
```

每个阶段出口：`go test ./... -count=1` 全绿。
