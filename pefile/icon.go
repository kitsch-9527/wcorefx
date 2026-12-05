//go:build windows

package pefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// ── Win32 structure definitions ───────────────────────────────────────────────

// ICONINFO corresponds to the Win32 ICONINFO structure.
type ICONINFO struct {
	fIcon    uint32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr // HBITMAP
	hbmColor uintptr // HBITMAP
}

// BITMAP corresponds to the Win32 BITMAP structure.
type BITMAP struct {
	bmType       int32
	bmWidth      int32
	bmHeight     int32
	bmWidthBytes int32
	bmPlanes     uint16
	bmBitsPixel  uint16
	bmBits       uintptr
}

// BITMAPINFOHEADER corresponds to the Win32 BITMAPINFOHEADER structure.
type BITMAPINFOHEADER struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

// ── Public API ────────────────────────────────────────────────────────────────

// ExtractIconBytes 从 PE 文件中提取第一个图标并返回 .ico 格式的完整字节。
//
// 使用 PrivateExtractIconsW 获取 HICON，然后通过 GetIconInfo + GetDIBits
// 将图标转换为 .ico 文件格式（含 ICO 文件头 + 目录 + 图像数据）。
//
// path - 目标 PE 文件路径（exe/dll/ico 资源所在文件）。
// 返回 .ico 格式的完整字节切片，可用于直接写入 .ico 文件。
// 文件无图标资源时返回 nil, nil（非错误）。
// 操作失败时返回错误。
func ExtractIconBytes(path string) ([]byte, error) {
	// 1. 检查文件是否存在
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}

	// 2. PrivateExtractIconsW 提取 HICON
	hIcon, err := extractHICON(path)
	if err != nil || hIcon == 0 {
		// 无图标或可恢复错误 → nil, nil
		return nil, nil
	}
	defer winapi.ProcDestroyIcon.Call(hIcon)

	// 3. GetIconInfo 获取位图句柄
	var iconInfo ICONINFO
	if !getIconInfo(hIcon, &iconInfo) {
		return nil, nil
	}
	// 注意：不调用 DeleteObject 释放 hbmMask/hbmColor
	// DestroyIcon 会自动清理它们

	// 4. GetObject 获取位图尺寸
	var colorBmp BITMAP
	if !getBitmapObject(iconInfo.hbmColor, &colorBmp) {
		return nil, nil
	}
	w := int(colorBmp.bmWidth)
	h := int(colorBmp.bmHeight)
	if w <= 0 || h <= 0 {
		return nil, nil
	}

	// 5. 创建设备上下文（用于 GetDIBits）
	hdc := createCompatibleDC()
	if hdc == 0 {
		return nil, nil
	}
	defer winapi.ProcDeleteDC.Call(hdc)

	// 6. 获取 XOR 位图数据（32bpp BGRA）
	xorData := getDIBits32(hdc, iconInfo.hbmColor, w, h)
	if xorData == nil {
		return nil, nil
	}

	// 7. 获取 AND 掩码数据（1bpp）
	andData := getDIBits1bpp(hdc, iconInfo.hbmMask, w, h)
	if andData == nil {
		// 32bpp 图标可能无 AND 掩码（透明度在 alpha 通道）
		andRowBytes := ((w + 31) / 32) * 4
		andData = make([]byte, andRowBytes*h)
	}

	// 8. 组装 .ico 文件
	return buildICO(w, h, xorData, andData), nil
}

// ── Internal helpers ──────────────────────────────────────────────────────────

// extractHICON 调用 PrivateExtractIconsW 获取第一个图标的 HICON。
// 文件无图标时返回 (0, nil)，不是错误。
func extractHICON(path string) (uintptr, error) {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}

	var hIcon uintptr
	var iconID uint32

	nIcons, err := winapi.ProcPrivateExtractIconsW.CallRet(
		uintptr(unsafe.Pointer(pathPtr)), // szFileName
		0,                                // nIconIndex（第一个）
		32, 32,                           // cxIcon, cyIcon（请求 32x32）
		uintptr(unsafe.Pointer(&hIcon)),  // phicon 输出
		uintptr(unsafe.Pointer(&iconID)), // piconid 输出
		1,                                // nIcons（请求 1 个）
		0,                                // flags
	)
	if err != nil {
		// ConvWin32: r1==0 且 GetLastError==0 时返回 EINVAL → 无图标
		if errors.Is(err, syscall.EINVAL) {
			return 0, nil
		}
		return 0, err
	}
	if nIcons == 0 || hIcon == 0 {
		return 0, nil
	}
	return hIcon, nil
}

// getIconInfo 调用 GetIconInfo 获取 HICON 的详细信息。
func getIconInfo(hIcon uintptr, info *ICONINFO) bool {
	return winapi.ProcGetIconInfo.Call(
		hIcon,
		uintptr(unsafe.Pointer(info)),
	) == nil
}

// getBitmapObject 调用 GetObjectW 获取 HBITMAP 的 BITMAP 结构。
func getBitmapObject(hBitmap uintptr, bmp *BITMAP) bool {
	return winapi.ProcGetObjectW.Call(
		hBitmap,
		uintptr(unsafe.Sizeof(BITMAP{})),
		uintptr(unsafe.Pointer(bmp)),
	) == nil
}

// createCompatibleDC 调用 CreateCompatibleDC(NULL) 创建屏幕兼容 DC。
func createCompatibleDC() uintptr {
	hdc, err := winapi.ProcCreateCompatibleDC.CallRet(0)
	if err != nil {
		return 0
	}
	return hdc
}

// getDIBits32 从 HBITMAP 提取 32bpp BGRA 像素数据。
// 返回 bottom-up 的像素数据，每像素 4 字节（B, G, R, A）。
func getDIBits32(hdc, hBitmap uintptr, w, h int) []byte {
	bmi := make([]byte, 40) // BITMAPINFOHEADER only (no palette for 32bpp)
	header := (*BITMAPINFOHEADER)(unsafe.Pointer(&bmi[0]))
	header.biSize = 40
	header.biWidth = int32(w)
	header.biHeight = int32(h) // 正数 = bottom-up
	header.biPlanes = 1
	header.biBitCount = 32
	header.biCompression = 0 // BI_RGB

	bufSize := w * h * 4
	buf := make([]byte, bufSize)

	err := winapi.ProcGetDIBits.Call(
		hdc,
		hBitmap,
		0, // uStartScan
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bmi[0])),
		0, // DIB_RGB_COLORS
	)
	if err != nil {
		return nil
	}
	return buf
}

// getDIBits1bpp 从 HBITMAP 提取 1bpp 掩码数据。
// 返回 bottom-up 的位图数据，每行对齐到 4 字节边界。
func getDIBits1bpp(hdc, hBitmap uintptr, w, h int) []byte {
	// BITMAPINFOHEADER (40) + 2×RGBQUAD 调色板 (8) = 48 字节
	bmi := make([]byte, 48)
	header := (*BITMAPINFOHEADER)(unsafe.Pointer(&bmi[0]))
	header.biSize = 40
	header.biWidth = int32(w)
	header.biHeight = int32(h)
	header.biPlanes = 1
	header.biBitCount = 1
	header.biCompression = 0 // BI_RGB

	// 设置调色板：位 0 = 黑色（不透明），位 1 = 白色（透明）
	palette := bmi[40:48]
	palette[0] = 0   // Blue
	palette[1] = 0   // Green
	palette[2] = 0   // Red
	palette[3] = 0   // Reserved
	palette[4] = 255 // Blue
	palette[5] = 255 // Green
	palette[6] = 255 // Red
	palette[7] = 0   // Reserved

	rowBytes := ((w + 31) / 32) * 4
	bufSize := rowBytes * h
	buf := make([]byte, bufSize)

	err := winapi.ProcGetDIBits.Call(
		hdc,
		hBitmap,
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bmi[0])),
		0, // DIB_RGB_COLORS
	)
	if err != nil {
		return nil
	}
	return buf
}

// ── .ico 文件格式构建 ───────────────────────────────────────────────────────────

// ICO 文件格式：
//   [ICONDIR]     6 字节
//   [ICONDIRENTRY] 16 字节
//   [图像数据]     BITMAPINFOHEADER + XOR 位图 + AND 掩码

func buildICO(w, h int, xorData, andData []byte) []byte {
	// 图像数据偏移 = ICONDIR(6) + ICONDIRENTRY(16) = 22
	const dataOffset = 22

	// 图像数据大小 = BITMAPINFOHEADER(40) + XOR + AND
	dataSize := uint32(40 + len(xorData) + len(andData))

	buf := new(bytes.Buffer)

	// ── ICONDIR ──────────────────────────────────────────────────────────
	binary.Write(buf, binary.LittleEndian, uint16(0)) // idReserved
	binary.Write(buf, binary.LittleEndian, uint16(1)) // idType (1 = ICO)
	binary.Write(buf, binary.LittleEndian, uint16(1)) // idCount

	// ── ICONDIRENTRY ─────────────────────────────────────────────────────
	if w >= 256 {
		buf.WriteByte(0)
	} else {
		buf.WriteByte(byte(w))
	}
	if h >= 256 {
		buf.WriteByte(0)
	} else {
		buf.WriteByte(byte(h))
	}
	buf.WriteByte(0)                                           // colorCount (0 = >= 256)
	buf.WriteByte(0)                                           // reserved
	binary.Write(buf, binary.LittleEndian, uint16(1))          // planes
	binary.Write(buf, binary.LittleEndian, uint16(32))         // bitCount
	binary.Write(buf, binary.LittleEndian, dataSize)           // sizeInBytes
	binary.Write(buf, binary.LittleEndian, uint32(dataOffset)) // imageOffset

	// ── BITMAPINFOHEADER inside image data ───────────────────────────────
	binary.Write(buf, binary.LittleEndian, uint32(40))                        // biSize
	binary.Write(buf, binary.LittleEndian, int32(w))                          // biWidth
	binary.Write(buf, binary.LittleEndian, int32(h*2))                        // biHeight (ICO: height*2)
	binary.Write(buf, binary.LittleEndian, uint16(1))                         // biPlanes
	binary.Write(buf, binary.LittleEndian, uint16(32))                        // biBitCount
	binary.Write(buf, binary.LittleEndian, uint32(0))                         // biCompression (BI_RGB)
	binary.Write(buf, binary.LittleEndian, uint32(len(xorData)+len(andData))) // biSizeImage
	binary.Write(buf, binary.LittleEndian, int32(0))                          // biXPelsPerMeter
	binary.Write(buf, binary.LittleEndian, int32(0))                          // biYPelsPerMeter
	binary.Write(buf, binary.LittleEndian, uint32(0))                         // biClrUsed
	binary.Write(buf, binary.LittleEndian, uint32(0))                         // biClrImportant

	// ── 像素数据 ──────────────────────────────────────────────────────────
	buf.Write(xorData) // XOR 位图
	buf.Write(andData) // AND 掩码

	return buf.Bytes()
}
