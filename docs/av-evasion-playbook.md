# AV Evasion & Build Troubleshooting Playbook

## 背景

Windows 安全工具（进程扫描、内存分析、hook 检测）在编译和运行时会被杀软拦截。本文档记录 `wcorefx` 项目积累的经验和解决方案。

---

## 1. 诊断流程

当 Go 项目编译失败报 `Access is denied` 或运行时被查杀时，按以下顺序排查：

### 1.1 区分编译时 vs 运行时

| 现象 | 原因 |
|------|------|
| `go build` 报 `read ... a.out.exe: Access is denied` | 杀软实时扫描锁定编译产物 |
| 编译成功，运行后进程被结束 | 杀软行为检测 |
| 编译成功，文件被隔离/删除 | 杀软静态扫描 |

### 1.2 确认杀软类型

```powershell
# 查看已安装的杀软
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct

# 查看安全相关进程
Get-Process | Where-Object { $_.ProcessName -match 'hips|defender|msmpeng|avast|kaspersky|bitdefender|huorong|sysdiag' }

# 查看安全服务
Get-Service | Where-Object { $_.DisplayName -match 'Huorong|Defender|Kaspersky|Sentinel' }
```

常见杀软及识别特征：

| 杀软 | 进程 | 服务 | 特点 |
|------|------|------|------|
| 火绒（Huorong） | HipsDaemon.exe | HipsDaemon | 国产，HIPS 主动防御，不能停 |
| Windows Defender | MsMpEng.exe | WinDefend | 可通过 `Add-MpPreference` 加排除 |
| 卡巴斯基 | avp.exe | AVP | 企业版不可停，个人版可暂停 |

### 1.3 测试基线

先编译一个最小 Go 程序，确认环境本身是否正常：

```powershell
mkdir testapp; cd testapp
go mod init test
echo 'package main; import "fmt"; func main() { fmt.Println("ok") }' > main.go
go build -o test.exe .
```

- 如果最小程序编译成功 → 问题在目标二进制的内容
- 如果最小程序也失败 → 环境问题（磁盘权限、TMP 目录、Go 工具链损坏）

---

## 2. 解决方案矩阵

### 2.1 编译时被拦截

#### 方案 A：添加杀软排除（推荐）

**火绒（Huorong）：**
```
右键托盘图标 → 安全设置 → 文件实时监控 → 排除设置
添加：项目目录、C:\msys64\tmp、%LOCALAPPDATA%\go-build
```

**Windows Defender（管理员 PowerShell）：**
```powershell
Add-MpPreference -ExclusionPath "E:\Code\go"
Add-MpPreference -ExclusionPath "C:\msys64\tmp"
Add-MpPreference -ExclusionProcess "go.exe"
Add-MpPreference -ExclusionProcess "link.exe"
```

#### 方案 B：更换编译临时目录

```powershell
$env:GOTMPDIR = "E:\buildtmp"
go build -o output.exe .
```

部分杀软不监控特定目录（如 `C:\Windows\Temp`），可尝试切换。

#### 方案 C：使用 -toolexec 添加延迟

```powershell
# wrapper.ps1
param([string]$tool, [string[]]$toolargs)
if ($tool -match "buildid") { Start-Sleep -Milliseconds 2000 }
& $tool $toolargs
exit $LASTEXITCODE

# 编译
go build -toolexec="powershell -NoProfile -File wrapper.ps1" -o output.exe .
```

给杀软完成扫描的时间，再执行 `buildid.exe` 回写。

### 2.2 运行时被拦截（静态分析）

#### 方案 A：移除 IAT 条目（推荐）

Windows API 会出现在 PE 文件的导入表中。使用直接 syscall 绕过：

```
Go 代码 → Plan 9 汇编 (SYSCALL) → NT 内核
```

跳过 kernel32.dll 和 ntdll.dll 的用户态代码。

实现结构（参见 `internal/directsys/`）：

```
sysnum_windows.go    — 从 ntdll 的 stub 函数解析 syscall number
syscall_windows.s    — SYSCALL 指令（Go Plan 9 汇编）
directsys.go         — Go 函数声明（无函数体）
```

#### 方案 B：XOR 混淆 API 名称

API 名称字符串在 `.rdata` 中可见，使用 XOR 加密：

```go
func xorStr(data []byte) string {
    key := byte(0xAB)
    buf := make([]byte, len(data))
    for i := range data { buf[i] = data[i] ^ key }
    return string(buf)
}

var ProcReadProcessMemory = NewProc(dKernel32,
    xorStr([]byte{0xF9, 0xCE, 0xCA, 0xCF, ...}))
```

参见 `internal/winapi/xor.go` 和 `internal/winapi/kernel32_mem_procs.go`。

#### 方案 C：运行时动态解析 API

不使用 `golang.org/x/sys/windows` 的静态绑定，而是运行时通过 `LoadLibrary` + `GetProcAddress` 动态获取函数地址，避免静态 IAT。

### 2.3 运行时被拦截（行为检测）

行为检测无法完全绕过——工具本质上就是要调用 `OpenProcess` + `ReadProcessMemory`。缓解措施：

- **签名二进制**：使用代码签名证书签名后，部分杀软降低检测级别
- **分离提权**：敏感操作放在单独的 DLL 中，主程序运行时加载
- **合法化场景**：声明工具用途（安全审计、EDR 测试），加数字签名

---

## 3. 技术方案详解：直接 syscall

### 3.1 原理

Windows x64 上，用户态 API 最终通过 `syscall` 指令进入内核。正常调用链：

```
App → kernel32!ReadProcessMemory → ntdll!NtReadVirtualMemory → SYSCALL → 内核
```

我们的方案：

```
App → Plan 9 汇编 → SYSCALL → 内核
```

跳过 kernel32 和 ntdll，避免：
- IAT 条目（PE 静态分析）
- 用户态 API hook（杀软 inline hook）
- ntdll stub 的签名检测

### 3.2 Syscall number 解析

每个 ntdll syscall stub 的第一条指令是 `mov eax, <syscall_number>`（字节 `B8 XX XX XX XX`）：

```go
func resolveSyscallNo(name string) uintptr {
    mod := windows.NewLazySystemDLL("ntdll.dll")
    proc := mod.NewProc(name)
    buf := (*[8]byte)(unsafe.Pointer(proc.Addr()))[:]
    if buf[0] != 0xB8 { return 0 }
    return uintptr(binary.LittleEndian.Uint32(buf[1:5]))
}
```

### 3.3 Plan 9 汇编模板

```asm
// func NtReadVirtualMemory(handle, addr, buf, size, nread unsafe.Pointer) int32
TEXT ·NtReadVirtualMemory(SB), $8-48
    MOVQ    nread+32(FP), AX
    MOVQ    AX, (SP)          // 5th arg on stack (x64 calling convention)
    MOVQ    handle+0(FP), R10
    MOVQ    R10, CX
    MOVQ    addr+8(FP), DX
    MOVQ    buf+16(FP), R8
    MOVQ    size+24(FP), R9
    MOVQ    ·ntReadVirtualMemoryCallno(SB), AX   // syscall number from Go global
    SYSCALL
    MOVL    AX, ret+40(FP)
    RET
```

### 3.4 注意事项

- **Plan 9 汇编的栈参数限制**：Windows x64 syscall 的 5th+ 参数通过栈传递，Plan 9 汇编在此场景下不稳定（Windows 11 24H2/Insider Build 测试中发现内核读取栈参数偏移不匹配）。对于 >4 参数的 syscall（`NtQueryVirtualMemory`、`NtReadVirtualMemory`），改为通过 ntdll 函数指针 + `syscall.SyscallN` 调用，≤4 参数保留纯汇编 SYSCALL。
- **Syscall number 版本依赖**：不同 Windows 版本的 syscall number 可能不同。`resolveSyscallNo` 在 init 时动态解析，不硬编码。

---

## 4. 项目结构参考

```
internal/
├── directsys/           # 直接 syscall 层
│   ├── directsys.go     #   ≤4 参数: 汇编 SYSCALL; >4 参数: ntdll 函数指针
│   ├── sysnum_windows.go
│   └── syscall_windows.s
├── winapi/              # XOR 混淆的 Windows API 绑定
│   ├── xor.go
│   ├── kernel32_mem_procs.go
│   ├── kernel32_inject_procs.go
│   └── ntdll_procs.go
└── nttypes/             # NT 结构体定义

ps/memscan/
├── memscan.go           # 纯 Go，direct syscall 扫描（无 CGo）
└── anomaly.go           # 扫描逻辑（异常检测）
```

---

## 5. C Shell + Go DLL 分离加载架构

### 原理

Go 编译的 PE 会引入 Go runtime 的导入表特征（`VirtualAlloc`、`CreateThread` 等）。将 Go 逻辑打包为 DLL，由 C shell 在运行时加载，可绕过 EXE 级别的静态分析。

### 项目结构（`cliTools/memscan`）

```
memscan/
├── cshell/
│   └── main.c              # C shell：解析 --pid，LoadLibrary 加载 DLL
├── dll/
│   ├── dllmain.go           # Go DLL：调用 wcorefx ps/memscan API
│   ├── go.mod               # replace → wcorefx 本地路径
│   └── go.sum
├── build.ps1                # 编译脚本：go build → gcc
├── memscan_c.exe            # 编译产物（~45 KB，C EXE）
├── memscan_core.dll         # 编译产物（~5 MB，Go DLL）
└── README.md
```

### 绕过原理

| 层 | 内容 | 导入表 | AV 分析 |
|----|------|--------|---------|
| C EXE | `LoadLibraryA` + `GetProcAddress` | 仅 `kernel32` | ✅ 干净，不触发静态分析 |
| Go DLL | 扫描逻辑 + direct syscall | Go runtime 导入表 | ⚠️ 运行时加载，不在 EXE 静态分析范围内 |

### 编译步骤

```powershell
# 1. 编译 Go DLL
cd dll
go build -buildmode=c-shared -o ..\memscan_core.dll .

# 2. 编译 C shell
gcc -O2 -s -o memscan_c.exe cshell/main.c -lkernel32

# 3. 运行
memscan_c.exe --pid <PID>
```

### 适用场景

- 需要分发独立扫描工具时
- Go 二进制被 AV 静态查杀，但 C shell 通过
- 需要最小 PE 文件规避网络层的哈希/签名检测


## 6. 快速排查 Checklist

- [ ] 确认杀软类型（火绒 / Defender / 其他）
- [ ] 添加编译目录和临时目录到杀软排除
- [ ] 检查 `$env:GOTMPDIR` 是否指向受监控目录
- [ ] 确认 `.s` 文件和 `import "C"` 不在同一包
- [ ] 确认 syscall number 解析成功（ntdll stub 格式正确）
- [ ] 编译时用 `go build -x` 查看完整构建命令
- [ ] 运行时用 Process Monitor 确认哪个驱动拦截
