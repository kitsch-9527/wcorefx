//go:build windows

package shimcache

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

func TestParseFromSystem(t *testing.T) {
	entries, err := ParseFromSystem()
	if err != nil {
		t.Fatalf("ParseFromSystem() error = %v", err)
	}
	t.Logf("Found %d Shimcache entries", len(entries))
	for _, e := range entries {
		if e.Path == "" {
			t.Error("Entry with empty Path")
		}
	}
	for i, e := range entries {
		if i >= 10 {
			break
		}
		t.Logf("  %s", e.Path)
	}
}

func TestParseWin7_Valid(t *testing.T) {
	count := 3
	blob := make([]byte, 4+count*552)
	binary.LittleEndian.PutUint32(blob[0:4], uint32(count))

	// Entry 0: "C:\Windows\System32\calc.exe"
	writeUTF16LE(blob[4+0*552:], `C:\Windows\System32\calc.exe`)
	binary.LittleEndian.PutUint32(blob[4+0*552+520:4+0*552+524], 0x0a0b0c0d)
	binary.LittleEndian.PutUint32(blob[4+0*552+524:4+0*552+528], 0x01d2f1e2)

	// Entry 1: "C:\Program Files\TestApp.exe"
	writeUTF16LE(blob[4+1*552:], `C:\Program Files\TestApp.exe`)
	binary.LittleEndian.PutUint32(blob[4+1*552+520:4+1*552+524], 0x0a0b0c0e)
	binary.LittleEndian.PutUint32(blob[4+1*552+524:4+1*552+528], 0x01d2f1e3)

	// Entry 2: "D:\Tools\analyzer.exe"
	writeUTF16LE(blob[4+2*552:], `D:\Tools\analyzer.exe`)
	binary.LittleEndian.PutUint32(blob[4+2*552+520:4+2*552+524], 0x0a0b0c0f)
	binary.LittleEndian.PutUint32(blob[4+2*552+524:4+2*552+528], 0x01d2f1e4)

	entries := parseBlob(blob)
	if len(entries) != count {
		t.Fatalf("parseBlob() returned %d entries, want %d", len(entries), count)
	}

	want := []struct {
		path      string
		low, high uint32
	}{
		{`C:\Windows\System32\calc.exe`, 0x0a0b0c0d, 0x01d2f1e2},
		{`C:\Program Files\TestApp.exe`, 0x0a0b0c0e, 0x01d2f1e3},
		{`D:\Tools\analyzer.exe`, 0x0a0b0c0f, 0x01d2f1e4},
	}

	for i, w := range want {
		if entries[i].Path != w.path {
			t.Errorf("entries[%d].Path = %q, want %q", i, entries[i].Path, w.path)
		}
		if want := winapi.FiletimeWordsToTime(w.low, w.high); !entries[i].LastModified.Equal(want) {
			t.Errorf("entries[%d].LastModified = %v, want %v", i, entries[i].LastModified, want)
		}
	}
}

func TestParseWin8_Valid(t *testing.T) {
	count := 2
	blob := make([]byte, 4+count*528)
	binary.LittleEndian.PutUint32(blob[0:4], uint32(count))

	writeUTF16LE(blob[4+0*528:], `C:\Windows\notepad.exe`)
	binary.LittleEndian.PutUint32(blob[4+0*528+520:4+0*528+524], 0x0a0b0c10)
	binary.LittleEndian.PutUint32(blob[4+0*528+524:4+0*528+528], 0x01d2f1e5)

	writeUTF16LE(blob[4+1*528:], `C:\Windows\regedit.exe`)
	binary.LittleEndian.PutUint32(blob[4+1*528+520:4+1*528+524], 0x0a0b0c11)
	binary.LittleEndian.PutUint32(blob[4+1*528+524:4+1*528+528], 0x01d2f1e6)

	entries := parseBlob(blob)
	if len(entries) != count {
		t.Fatalf("parseBlob() returned %d entries, want %d", len(entries), count)
	}
	if entries[0].Path != `C:\Windows\notepad.exe` {
		t.Errorf("entries[0].Path = %q", entries[0].Path)
	}
	if entries[1].Path != `C:\Windows\regedit.exe` {
		t.Errorf("entries[1].Path = %q", entries[1].Path)
	}
}

func TestParseWin7_RejectsWin8Blob(t *testing.T) {
	// A Win8 blob should NOT be parsed by parseWin7 (entry size 552 > 528)
	count := 2
	blob := make([]byte, 4+count*528)
	binary.LittleEndian.PutUint32(blob[0:4], uint32(count))
	writeUTF16LE(blob[4+0*528:], `x`)
	writeUTF16LE(blob[4+1*528:], `y`)

	entries := parseWin7(blob, count)
	if entries != nil {
		t.Error("parseWin7 should return nil for Win8 blob")
	}
}

func writeUTF16LE(buf []byte, s string) {
	encoded := utf16.Encode([]rune(s + "\x00"))
	for i, r := range encoded {
		binary.LittleEndian.PutUint16(buf[i*2:], r)
	}
}

func TestParseBlobTestdata(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "appcompatcache.bin"))
	if err != nil {
		t.Fatal(err)
	}
	entries := parseBlob(data)
	if len(entries) != 1 {
		t.Fatalf("parseBlob() returned %d entries, want 1", len(entries))
	}
	if entries[0].Path != "notepad.exe" {
		t.Errorf("Path = %q, want %q", entries[0].Path, "notepad.exe")
	}
}

func TestParseFromHiveUnsupported(t *testing.T) {
	_, err := ParseFromHive(`C:\Windows\System32\config\SYSTEM`)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ParseFromHive() error = %v, want ErrUnsupported", err)
	}
}
