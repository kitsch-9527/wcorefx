//go:build windows

package registry

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestExportToRegBasic(t *testing.T) {
	var buf bytes.Buffer
	err := ExportToReg(`HKLM\Software\Microsoft\Windows\CurrentVersion`, &buf)
	if err != nil {
		t.Fatalf("ExportToReg failed: %v", err)
	}

	// 检查 BOM (UTF-16 LE)
	expectedBOM := []byte{0xFF, 0xFE}
	if !bytes.HasPrefix(buf.Bytes(), expectedBOM) {
		t.Fatal("missing UTF-16 LE BOM")
	}

	// 解码前几个字符检查文件头
	content := decodeUTF16(buf.Bytes())
	if !strings.HasPrefix(content, "Windows Registry Editor Version 5.00") {
		t.Fatal("missing file header")
	}

	// 检查是否包含键的起始标记
	if !strings.Contains(content, "\r\n[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion]") {
		t.Fatal("missing key header in output")
	}

	// 检查是否有值条目
	if !strings.Contains(content, "=\"") && !strings.Contains(content, "=dword:") && !strings.Contains(content, "=hex") {
		t.Fatal("no value entries found")
	}

	t.Logf("Export size: %d bytes", buf.Len())
	// 打印前几个非空行的预览
	lines := strings.Split(content, "\r\n")
	previewCount := 0
	for _, line := range lines {
		if line == "" {
			continue
		}
		t.Logf("  %s", line)
		previewCount++
		if previewCount >= 10 {
			break
		}
	}
}

func TestExportToRegNonExistentKey(t *testing.T) {
	var buf bytes.Buffer
	err := ExportToReg(`HKCR\.abc_wcorefx_test_notexist`, &buf)
	if err == nil {
		t.Fatal("expected error for non-existent key, got nil")
	}
}

func TestExportToRegDwordValue(t *testing.T) {
	// 创建一个已知的测试键来验证 DWORD 导出格式
	testPath := `HKCU\Software\wcorefx_export_test`
	if err := CreateKey(testPath); err != nil {
		t.Fatal(err)
	}
	defer DeleteKey(testPath)

	if err := SetDWORD(testPath, "TestValue", 0xDEADBEEF); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := ExportToReg(testPath, &buf); err != nil {
		t.Fatal(err)
	}

	content := decodeUTF16(buf.Bytes())
	if !strings.Contains(content, `"TestValue"=dword:DEADBEEF`) {
		t.Fatalf("DWORD value not correctly formatted.\nGot content:\n%s", content)
	}
}

func TestExportToRegStringValue(t *testing.T) {
	testPath := `HKCU\Software\wcorefx_export_test2`
	if err := CreateKey(testPath); err != nil {
		t.Fatal(err)
	}
	defer DeleteKey(testPath)

	if err := SetString(testPath, "TestStr", "hello world"); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := ExportToReg(testPath, &buf); err != nil {
		t.Fatal(err)
	}

	content := decodeUTF16(buf.Bytes())
	if !strings.Contains(content, `"TestStr"="hello world"`) {
		t.Fatalf("string value not correctly formatted.\nGot content:\n%s", content)
	}
}

func TestExportToRegSubKeyRecursion(t *testing.T) {
	basePath := `HKCU\Software\wcorefx_export_parent`
	childPath := basePath + `\ChildKey`
	if err := CreateKey(childPath); err != nil {
		t.Fatal(err)
	}
	defer DeleteKey(basePath)

	if err := SetString(childPath, "ChildVal", "data"); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := ExportToReg(basePath, &buf); err != nil {
		t.Fatal(err)
	}

	content := decodeUTF16(buf.Bytes())
	if !strings.Contains(content, `[HKEY_CURRENT_USER\Software\wcorefx_export_parent\ChildKey]`) {
		t.Fatal("subkey not found in export")
	}
	if !strings.Contains(content, `"ChildVal"="data"`) {
		t.Fatal("subkey value not found in export")
	}
}

func TestExportToRegDefaultValue(t *testing.T) {
	testPath := `HKCU\Software\wcorefx_export_default`
	if err := CreateKey(testPath); err != nil {
		t.Fatal(err)
	}
	defer DeleteKey(testPath)

	// 设置默认值（空名称）
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\wcorefx_export_default`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if err := k.SetStringValue("", "default value data"); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := ExportToReg(testPath, &buf); err != nil {
		t.Fatal(err)
	}

	content := decodeUTF16(buf.Bytes())
	if !strings.Contains(content, `@="default value data"`) {
		t.Fatalf("default value not correctly formatted.\nGot content:\n%s", content)
	}
}
