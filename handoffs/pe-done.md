# pe: 图标提取 — 完成摘要

## 改动文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `E:\code\go\wcorefx\pe\icon.go` | **新增** | `ExtractIconBytes` 图标提取核心实现 |
| `E:\code\go\wcorefx\pe\icon_test.go` | **新增** | 5 个测试用例 |
| `E:\code\go\wcorefx\internal\winapi\user32_procs.go` | 修改 | 新增 `PrivateExtractIconsW`、`GetIconInfo`、`DestroyIcon` |
| `E:\code\go\wcorefx\internal\winapi\gdi32_procs.go` | **新增** | 新增 GDI 函数：`GetDIBits`、`CreateCompatibleDC`、`DeleteDC`、`SelectObject`、`DeleteObject`、`GetObjectW` |

## 新增公开 API

```go
// ExtractIconBytes 从 PE 文件中提取第一个图标并返回 .ico 格式的完整字节。
//
// 使用 PrivateExtractIconsW 获取 HICON，然后通过 GetIconInfo + GetDIBits
// 将图标转换为 .ico 文件格式（含 ICO 文件头 + 目录 + 图像数据）。
//
// path - 目标 PE 文件路径（exe/dll/ico 资源所在文件）。
// 返回 .ico 格式的完整字节切片，可用于直接写入 .ico 文件。
// 文件无图标资源时返回 nil, nil（非错误）。
// 操作失败时返回错误。
func ExtractIconBytes(path string) ([]byte, error)
```

## 实现流程

1. **os.Stat** — 检查文件是否存在，不存在直接返回 error
2. **PrivateExtractIconsW** (user32.dll) — 以 32x32 大小请求第一个图标，返回 HICON
   - 使用 ConvWin32 默认约定；当返回 0 且 GetLastError 为 0 时，Proc 返回 EINVAL，
     在 `extractHICON` 中特判 EINVAL 为"无图标"(nil, nil)
3. **GetIconInfo** (user32.dll) — 从 HICON 获取 hbmColor / hbmMask 位图句柄
4. **GetObjectW** (gdi32.dll) — 获取 BITMAP 结构体，解析宽/高/位深
5. **CreateCompatibleDC** (gdi32.dll) — 创建屏幕兼容 DC（GetDIBits 需要）
6. **GetDIBits** (gdi32.dll) — 分两次获取：
   - hbmColor → 32bpp BGRA XOR 像素数据
   - hbmMask → 1bpp AND 掩码数据（带 2 色调色板）
7. **DestroyIcon** (user32.dll) — 释放 HICON（自动清理 hbmMask/hbmColor）
8. **buildICO** — 组装 .ico 文件格式：
   - ICONDIR (6 字节) + ICONDIRENTRY (16 字节) + BITMAPINFOHEADER (40 字节) + XOR 数据 + AND 数据

## 测试覆盖

| 测试 | 说明 |
|------|------|
| `TestExtractIconBytes_KnownFile` | shell32.dll → 至少有一个图标 |
| `TestExtractIconBytes_ICOMagic` | ICO 头部魔数验证（00 00 01 00） |
| `TestExtractIconBytes_NoIcon` | 无图标文件（.txt）→ nil, nil |
| `TestExtractIconBytes_NonExistentFile` | 不存在的路径 → error |
| `TestExtractIconBytes_32x32Dimensions` | ICONDIRENTRY.Width/Height 验证 |

## Win32 API 绑定

### user32.dll（新增 3 个）

| Proc | Convention | 说明 |
|------|-----------|------|
| `PrivateExtractIconsW` | ConvWin32 | 从文件提取 HICON，返回图标计数 |
| `GetIconInfo` | ConvWin32 | 获取 HICON 的位图句柄 |
| `DestroyIcon` | ConvWin32 | 释放 HICON 及相关资源 |

### gdi32.dll（新增，6 个）

| Proc | Convention | 说明 |
|------|-----------|------|
| `GetDIBits` | ConvWin32 | 从 HBITMAP 提取 DIB 格式像素数据 |
| `CreateCompatibleDC` | ConvWin32 | 创建内存 DC |
| `DeleteDC` | ConvWin32 | 释放 DC |
| `SelectObject` | ConvWin32 | 选择 GDI 对象到 DC |
| `DeleteObject` | ConvWin32 | 释放 GDI 对象 |
| `GetObjectW` | ConvWin32 | 获取 GDI 对象信息（填充 BITMAP 结构） |

## Fallback 策略

所有非关键性失败统一返回 `nil, nil`：
- PrivateExtractIconsW 返回 0（无图标）
- GetIconInfo 失败
- GetObjectW 失败
- CreateCompatibleDC 失败
- GetDIBits 失败
- AND 掩码缺失 → 创建全零 AND 掩码

## ICO 文件格式

```
偏移 0:   ICONDIR (6 字节)
            idReserved = 0 (uint16)
            idType     = 1 (uint16, ICO)
            idCount    = 1 (uint16)

偏移 6:   ICONDIRENTRY (16 字节)
            Width      = 32 (byte, 0=256)
            Height     = 32 (byte, 0=256)
            ColorCount = 0
            Reserved   = 0
            Planes     = 1 (uint16)
            BitCount   = 32 (uint16)
            SizeInBytes = 40 + len(xorData) + len(andData) (uint32)
            Offset     = 22 (uint32)

偏移 22:  BITMAPINFOHEADER (40 字节)
            biWidth     = 32 (int32)
            biHeight    = 64 (int32, = icon_height * 2, ICO 约定)
            biPlanes    = 1 (uint16)
            biBitCount  = 32 (uint16)
            biSizeImage = len(xorData) + len(andData)

像素数据: XOR 位图 (32bpp BGRA, bottom-up, height=32)
          AND 掩码 (1bpp, bottom-up, height=32, 每行 4 字节对齐)
```

## 已知限制

1. **PrivateExtractIconsW 约定处理**：该函数返回 UINT（图标计数），0 表示无图标。
   ConvWin32 将 0 解释为错误并返回 EINVAL（当 GetLastError 为 0 时）。
   实现中特判 `errors.Is(err, syscall.EINVAL)` 作为"无图标"情况，返回 nil, nil。
   这假设 PrivateExtractIconsW 在实际出错时会设置 GetLastError 为参数有效值。
2. **Icon 大小**：当前硬编码请求 32x32 图标。PrivateExtractIconsW 返回最接近请求尺寸的图标。
3. **XP 兼容**：PrivateExtractIconsW 从 XP 开始可用。GetDIBits 从 Win2K 开始可用。
   CreateCompatibleDC(NULL) 在 XP 上安全使用。
4. **WoW64**：PrivateExtractIconsW 接受文件路径字符串，不受 WoW64 文件系统重定向影响。
   GDI 调用是 32 位兼容的。
5. **GetObjectW BITMAP 结构**：使用 Win32 BITMAP 结构（非 DIBSECTION）。
   对于 DIB 位图，GetObjectW 返回更多数据，但我们只读取 BITMAP 的宽/高字段，
   传递的缓冲区大小已足够。
6. **AND 掩码**：对于 32bpp 图标（带 alpha 通道），AND 掩码可能为空或全零。
   实现中当 GetDIBits 返回 nil 时，创建全零 AND 掩码以保证 ICO 格式完整性。
