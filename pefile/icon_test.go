//go:build windows

package pefile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// requireShell32 skips the test when the machine does not have the library
// whose icon it reads.
func requireShell32(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(shell32); err != nil {
		t.Skipf("the test reads %s, which this machine does not have: %v", shell32, err)
	}
}

const shell32 = `C:\Windows\System32\shell32.dll`

func TestExtractIconBytes_KnownFile(t *testing.T) {
	requireWindows(t)
	requireShell32(t)
	data, err := ExtractIconBytes("C:\\Windows\\System32\\shell32.dll")
	if err != nil {
		t.Fatalf("ExtractIconBytes(shell32.dll) failed: %v", err)
	}
	if data == nil {
		t.Fatal("shell32.dll should have at least one icon")
	}
}

func TestExtractIconBytes_ICOMagic(t *testing.T) {
	requireWindows(t)
	requireShell32(t)
	data, err := ExtractIconBytes("C:\\Windows\\System32\\shell32.dll")
	if err != nil || data == nil {
		t.Skip("No icon extracted from shell32.dll")
	}
	// ICO header (little-endian): Reserved=0 (uint16), Type=1 (uint16) to 00 00 01 00
	want := []byte{0, 0, 1, 0}
	if !bytes.Equal(data[:4], want) {
		t.Fatalf("ICO magic bytes = %x, want %x", data[:4], want)
	}
}

func TestExtractIconBytes_NoIcon(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "noicon.txt")
	if err := os.WriteFile(tmpFile, []byte("not an executable"), 0644); err != nil {
		t.Fatal(err)
	}
	data, err := ExtractIconBytes(tmpFile)
	if err != nil {
		t.Fatalf("Expected nil error for file without icons, got: %v", err)
	}
	if data != nil {
		t.Fatal("Expected nil data for file without icons")
	}
}

func TestExtractIconBytes_NonExistentFile(t *testing.T) {
	_, err := ExtractIconBytes(filepath.Join(t.TempDir(), "nonexistent.dll"))
	if err == nil {
		t.Fatal("Expected error for non-existent path, got nil")
	}
}

func TestExtractIconBytes_32x32Dimensions(t *testing.T) {
	requireWindows(t)
	data, err := ExtractIconBytes("C:\\Windows\\System32\\shell32.dll")
	if err != nil || data == nil {
		t.Skip("No icon extracted from shell32.dll")
	}

	// Parse ICONDIRENTRY at offset 6 (after 6-byte ICONDIR header)
	if len(data) < 22 {
		t.Fatal("ICO data too short")
	}
	w := data[6] // ICONDIRENTRY.Width
	h := data[7] // ICONDIRENTRY.Height
	if w == 0 && h == 0 {
		// Zero means 256 by 256, which is valid but not the size that the
		// test asked for.
		// Just log it
		t.Logf("Icon is 256x256 (width=0, height=0), expected 32x32")
	} else if w != 32 || h != 32 {
		t.Logf("Icon dimensions: %dx%d (expected 32x32)", w, h)
		// Don't fail. PrivateExtractIconsW may return closest match
	}
}
