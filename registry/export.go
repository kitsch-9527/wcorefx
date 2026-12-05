//go:build windows

package registry

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

// rootKeyFullName maps registry.Key back to the full root key name for .reg format
var rootKeyFullName = map[registry.Key]string{
	registry.CLASSES_ROOT:   "HKEY_CLASSES_ROOT",
	registry.CURRENT_USER:   "HKEY_CURRENT_USER",
	registry.LOCAL_MACHINE:  "HKEY_LOCAL_MACHINE",
	registry.USERS:          "HKEY_USERS",
	registry.CURRENT_CONFIG: "HKEY_CURRENT_CONFIG",
}

// ExportToReg 导出指定注册表路径下的所有键和值为 .reg 文件格式。
// 输出 UTF-16 LE BOM + 标准 .reg 格式内容，与 reg.exe export 兼容。
func ExportToReg(p string, w io.Writer) error {
	// 解析路径，支持根键本身或含子键的路径
	parts := strings.SplitN(p, "\\", 2)
	rootKeyStr := strings.ToUpper(parts[0])
	rootKey, ok := rootKeyMap[rootKeyStr]
	if !ok {
		return fmt.Errorf("unknown root key: %s", parts[0])
	}
	var subPath string
	if len(parts) >= 2 {
		subPath = parts[1]
	}

	// 构建 .reg 格式的完整路径
	fullPath := rootKeyFullName[rootKey]
	if subPath != "" {
		fullPath += "\\" + subPath
	}

	// 验证根键可访问
	k, err := registry.OpenKey(rootKey, subPath, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return fmt.Errorf("open key failed: %w", err)
	}
	k.Close()

	// 写入 UTF-16 LE BOM
	if _, err := w.Write([]byte{0xFF, 0xFE}); err != nil {
		return err
	}
	// 写入文件头
	if err := writeUTF16(w, "Windows Registry Editor Version 5.00\r\n"); err != nil {
		return err
	}

	return exportKey(w, rootKey, subPath, fullPath)
}

// exportKey 递归导出单个键及其所有子键
func exportKey(w io.Writer, rootKey registry.Key, subPath, fullPath string) error {
	k, err := registry.OpenKey(rootKey, subPath, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil // 跳过无权访问的键
	}
	defer k.Close()

	// 写入键头
	if err := writeUTF16(w, "\r\n["+fullPath+"]\r\n"); err != nil {
		return err
	}

	// 枚举并写入所有值
	names, err := k.ReadValueNames(0)
	if err == nil {
		for _, name := range names {
			if err := writeValue(w, k, name); err != nil {
				continue
			}
		}
	}

	// 枚举并递归子键
	subKeys, err := k.ReadSubKeyNames(0)
	if err == nil {
		for _, sk := range subKeys {
			skFullPath := fullPath + "\\" + sk
			var skSubPath string
			if subPath != "" {
				skSubPath = subPath + "\\" + sk
			} else {
				skSubPath = sk
			}
			if err := exportKey(w, rootKey, skSubPath, skFullPath); err != nil {
				continue
			}
		}
	}
	return nil
}

// writeValue 写入单个注册表值条目到 .reg 格式
func writeValue(w io.Writer, k registry.Key, name string) error {
	bufSize, valType, err := k.GetValue(name, nil)
	if err != nil {
		return err
	}

	buf := make([]byte, bufSize)
	read, _, err := k.GetValue(name, buf)
	if err != nil {
		return err
	}
	buf = buf[:read]

	// 值名称: "" 表示默认值用 @, 否则用 "Name"
	var valueName string
	if name == "" {
		valueName = "@"
	} else {
		valueName = `"` + escapeRegString(name) + `"`
	}

	var line string
	switch valType {
	case registry.SZ:
		// 注册表原始数据是 UTF-16 LE，解码为 Go string 再写
		s := decodeUTF16(buf)
		line = fmt.Sprintf(`%s="%s"`+"\r\n", valueName, escapeRegString(s))

	case registry.EXPAND_SZ:
		// hex(2) 输出原始字节（UTF-16 LE 编码），不转换
		line = fmt.Sprintf("%s=hex(2):%s\r\n", valueName, hexEncode(buf))

	case registry.DWORD:
		var v uint32
		if len(buf) >= 4 {
			v = uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24
		}
		line = fmt.Sprintf("%s=dword:%08X\r\n", valueName, v)

	case registry.DWORD_BIG_ENDIAN:
		line = fmt.Sprintf("%s=hex(5):%s\r\n", valueName, hexEncode(buf))

	case registry.QWORD:
		line = fmt.Sprintf("%s=hex(b):%s\r\n", valueName, hexEncode(buf))

	case registry.MULTI_SZ:
		line = fmt.Sprintf("%s=hex(7):%s\r\n", valueName, hexEncode(buf))

	case registry.BINARY:
		line = fmt.Sprintf("%s=hex:%s\r\n", valueName, hexEncode(buf))

	case registry.NONE:
		line = fmt.Sprintf("%s=hex(0):%s\r\n", valueName, hexEncode(buf))

	case registry.LINK:
		line = fmt.Sprintf("%s=hex(6):%s\r\n", valueName, hexEncode(buf))

	default:
		// 未知类型用 hex 直接输出原始数据
		line = fmt.Sprintf("%s=hex:%s\r\n", valueName, hexEncode(buf))
	}

	return writeUTF16(w, line)
}

// hexEncode 将字节切片编码为 .reg 格式的十六进制字符串
// 输出格式: 01,00,02,ab,ff
func hexEncode(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(data) * 3)
	for i, v := range data {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%02x", v)
	}
	return b.String()
}

// escapeRegString 转义 .reg 格式字符串中的特殊字符
func escapeRegString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// writeUTF16 将字符串以 UTF-16 LE 编码写入 writer
func writeUTF16(w io.Writer, s string) error {
	runes := []rune(s)
	encoded := utf16.Encode(runes)
	buf := make([]byte, len(encoded)*2)
	for i, r := range encoded {
		buf[i*2] = byte(r)
		buf[i*2+1] = byte(r >> 8)
	}
	_, err := w.Write(buf)
	return err
}

// decodeUTF16 将 UTF-16 LE 编码的字节解码为 Go 字符串
func decodeUTF16(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	// 跳过 BOM (0xFFFE)
	offset := 0
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		offset = 2
	}
	// 去除尾部 null 字节对齐
	trimmed := data[offset:]
	for len(trimmed) >= 2 && trimmed[len(trimmed)-1] == 0 && trimmed[len(trimmed)-2] == 0 {
		trimmed = trimmed[:len(trimmed)-2]
	}
	if len(trimmed)%2 != 0 {
		trimmed = trimmed[:len(trimmed)-1]
	}

	u := make([]uint16, len(trimmed)/2)
	for i := range u {
		u[i] = uint16(trimmed[i*2]) | uint16(trimmed[i*2+1])<<8
	}

	runes := make([]rune, 0, len(u))
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r >= 0xD800 && r <= 0xDBFF && i+1 < len(u) {
			low := rune(u[i+1])
			if low >= 0xDC00 && low <= 0xDFFF {
				r = (r-0xD800)<<10 + (low - 0xDC00) + 0x10000
				i++
			}
		}
		runes = append(runes, r)
	}
	return string(runes)
}
