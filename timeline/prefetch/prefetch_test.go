//go:build windows

package prefetch

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// buildPrefetch returns a prefetch file of the version with the name, the
// run count and the times that the test gives it.
func buildPrefetch(version uint32, name string, runCount uint32, lastRun, created uint64) []byte {
	data := make([]byte, minPfSize+16)
	binary.LittleEndian.PutUint32(data[4:], version)
	copy(data[8:], sccaMagic)
	copy(data[pf30NameOffset:], name)

	switch version {
	case pf30Version:
		binary.LittleEndian.PutUint32(data[pf30RunCountOffset:], runCount)
		binary.LittleEndian.PutUint64(data[pf30LastRunOffset:], lastRun)
		binary.LittleEndian.PutUint64(data[pf30CreatedOffset:], created)
	case pf10Version, pf10v2Version:
		binary.LittleEndian.PutUint32(data[pf10RunCountOffset:], runCount)
		binary.LittleEndian.PutUint64(data[pf10LastRunOffset:], lastRun)
		binary.LittleEndian.PutUint64(data[pf10CreatedOffset:], created)
	}
	return data
}

const (
	lastRunFiletime = 129079947400000000 // 2010-01-15T02:05:40Z
	createdFiletime = 128000000000000000 // 2006-08-17T19:33:20Z
)

func TestParse(t *testing.T) {
	tests := []struct {
		name     string
		version  uint32
		runCount uint32
	}{
		{"a PF30 file of Windows 10", pf30Version, 7},
		{"a PF10 file of Windows 8", pf10Version, 3},
		{"a PF10 file of Windows 8.1", pf10v2Version, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := parse(buildPrefetch(tt.version, "NOTEPAD.EXE", tt.runCount, lastRunFiletime, createdFiletime), "notepad.pf")
			if err != nil {
				t.Fatalf("parse() failed: %v", err)
			}
			if info.Executable != "NOTEPAD.EXE" {
				t.Errorf("Executable = %q, want %q", info.Executable, "NOTEPAD.EXE")
			}
			if info.Path != "notepad.pf" {
				t.Errorf("Path = %q, want %q", info.Path, "notepad.pf")
			}
			if info.RunCount != tt.runCount {
				t.Errorf("RunCount = %d, want %d", info.RunCount, tt.runCount)
			}
			lastRun := uint64(lastRunFiletime)
			if want := winapi.FiletimeWordsToTime(uint32(lastRun), uint32(lastRun>>32)); !info.LastRun.Equal(want) {
				t.Errorf("LastRun = %v, want %v", info.LastRun, want)
			}
			created := uint64(createdFiletime)
			if want := winapi.FiletimeWordsToTime(uint32(created), uint32(created>>32)); !info.Created.Equal(want) {
				t.Errorf("Created = %v, want %v", info.Created, want)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	valid := buildPrefetch(pf30Version, "A.EXE", 1, lastRunFiletime, createdFiletime)

	tests := []struct {
		name  string
		data  []byte
		match func(error) bool
	}{
		{"a file that is too small", valid[:20], func(error) bool { return true }},
		{"a file with another signature", func() []byte {
			data := append([]byte(nil), valid...)
			data[8] = 'X'
			return data
		}(), func(error) bool { return true }},
		{"a version that the package does not know", func() []byte {
			data := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint32(data[4:], 0x99)
			return data
		}(), func(error) bool { return true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parse(tt.data, "x.pf"); err == nil {
				t.Error("parse() returned no error")
			}
		})
	}

	// The version that the package does not know gives the name that the
	// file records together with the error.
	data := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(data[4:], 0x99)
	info, err := parse(data, "x.pf")
	if err == nil {
		t.Fatal("parse() of an unknown version returned no error")
	}
	if info == nil || info.Executable != "A.EXE" {
		t.Errorf("parse() = %+v, want the name of the file with the error", info)
	}
}

func TestParseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "NOTEPAD.EXE-1234.pf")
	if err := os.WriteFile(path, buildPrefetch(pf30Version, "NOTEPAD.EXE", 2, lastRunFiletime, createdFiletime), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile() failed: %v", err)
	}
	if info.RunCount != 2 {
		t.Errorf("RunCount = %d, want 2", info.RunCount)
	}
	if _, err := ParseFile(filepath.Join(dir, "missing.pf")); err == nil {
		t.Error("ParseFile() of a file that does not exist returned no error")
	}
}

func TestParseDir(t *testing.T) {
	dir := t.TempDir()
	good := buildPrefetch(pf30Version, "A.EXE", 1, lastRunFiletime, createdFiletime)
	if err := os.WriteFile(filepath.Join(dir, "A.EXE-1.pf"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "BROKEN.pf"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	infos, err := ParseDir(dir)
	if err != nil {
		t.Fatalf("ParseDir() failed: %v", err)
	}
	if len(infos) != 1 || infos[0].Executable != "A.EXE" {
		t.Errorf("ParseDir() = %+v, want the one good file", infos)
	}
}

func TestParseFileTestdata(t *testing.T) {
	path := filepath.Join("testdata", "NOTEPAD.EXE-1234.pf")
	info, err := ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile(%q) failed: %v", path, err)
	}
	if info.Executable != "NOTEPAD.EXE" {
		t.Errorf("Executable = %q, want %q", info.Executable, "NOTEPAD.EXE")
	}
	if info.RunCount != 4 {
		t.Errorf("RunCount = %d, want 4", info.RunCount)
	}
}
