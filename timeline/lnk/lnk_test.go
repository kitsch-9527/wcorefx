//go:build windows

package lnk

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// The flags of a link that the tests build.
const (
	flagName      = 0x00000004
	flagWorkDir   = 0x00000010
	flagArguments = 0x00000020
	flagRelative  = 0x00000008
)

// countedString writes a string as the format records it: a count that
// includes the null character, and the characters.
func countedString(b *bytes.Buffer, s string) {
	units := append(utf16.Encode([]rune(s)), 0)
	binary.Write(b, binary.LittleEndian, uint16(len(units)))
	binary.Write(b, binary.LittleEndian, units)
}

// buildLink returns a Shell Link file with the strings that the flags
// select.
func buildLink(flags uint32, name, relative, workDir, arguments string) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(76)) // HeaderSize
	b.Write(linkCLSID[:])
	binary.Write(&b, binary.LittleEndian, flags)
	binary.Write(&b, binary.LittleEndian, uint32(0x20)) // FILE_ATTRIBUTE_ARCHIVE
	for i := 0; i < 3; i++ {                            // three times
		binary.Write(&b, binary.LittleEndian, uint64(0))
	}
	binary.Write(&b, binary.LittleEndian, uint32(0)) // FileSize
	binary.Write(&b, binary.LittleEndian, int32(3))  // IconIndex
	binary.Write(&b, binary.LittleEndian, int32(1))  // ShowCommand
	binary.Write(&b, binary.LittleEndian, uint16(0)) // HotKey
	b.Write(make([]byte, 10))                        // reserved

	if flags&flagName != 0 {
		countedString(&b, name)
	}
	if flags&flagRelative != 0 {
		countedString(&b, relative)
	}
	if flags&flagWorkDir != 0 {
		countedString(&b, workDir)
	}
	if flags&flagArguments != 0 {
		countedString(&b, arguments)
	}
	return b.Bytes()
}

func TestParse(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		target    string
		workDir   string
		arguments string
		icon      int32
	}{
		{
			name:      "a link with a relative target",
			data:      buildLink(flagRelative|flagWorkDir|flagArguments, "", `..\notepad.exe`, `C:\Windows`, "-n"),
			target:    `..\notepad.exe`,
			workDir:   `C:\Windows`,
			arguments: "-n",
			icon:      3,
		},
		{
			name: "a link with a name alone",
			data: buildLink(flagName, "Notepad", "", "", ""),
			icon: 3,
		},
		{
			name: "a link without strings",
			data: buildLink(0, "", "", "", ""),
			icon: 3,
		},
		{
			name: "a link with empty strings",
			data: buildLink(flagRelative|flagWorkDir|flagArguments, "", "", "", ""),
			icon: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := parse(tt.data)
			if err != nil {
				t.Fatalf("parse() failed: %v", err)
			}
			if info.TargetPath != tt.target {
				t.Errorf("TargetPath = %q, want %q", info.TargetPath, tt.target)
			}
			if info.WorkingDir != tt.workDir {
				t.Errorf("WorkingDir = %q, want %q", info.WorkingDir, tt.workDir)
			}
			if info.Arguments != tt.arguments {
				t.Errorf("Arguments = %q, want %q", info.Arguments, tt.arguments)
			}
			if info.IconIndex != tt.icon {
				t.Errorf("IconIndex = %d, want %d", info.IconIndex, tt.icon)
			}
		})
	}
}

func TestParseTimes(t *testing.T) {
	data := buildLink(0, "", "", "", "")
	created := winapi.FiletimeWordsToTime(0x3c673200, 0x01ca9587) // 2010-01-15T02:05:40Z
	binary.LittleEndian.PutUint32(data[28:], 0x3c673200)
	binary.LittleEndian.PutUint32(data[32:], 0x01ca9587)
	info, err := parse(data)
	if err != nil {
		t.Fatalf("parse() failed: %v", err)
	}
	if !info.CreationTime.Equal(created) {
		t.Errorf("CreationTime = %v, want %v", info.CreationTime, created)
	}
	if !info.AccessedTime.IsZero() || !info.ModifiedTime.IsZero() {
		t.Errorf("the times that the link does not record are %v and %v, want the zero time", info.AccessedTime, info.ModifiedTime)
	}
	if info.CreationTime.Location() != time.UTC {
		t.Errorf("CreationTime is in %v, want UTC", info.CreationTime.Location())
	}
}

func TestParseInvalid(t *testing.T) {
	valid := buildLink(flagRelative, "", `a.exe`, "", "")

	tests := []struct {
		name string
		data []byte
	}{
		{"a file shorter than the header", valid[:40]},
		{"a header of the wrong size", func() []byte {
			data := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint32(data, 20)
			return data
		}()},
		{"a file that is not a link", func() []byte {
			data := append([]byte(nil), valid...)
			data[4] = 0xff // the first byte of the class identifier
			return data
		}()},
		{"a link whose string does not end", func() []byte {
			data := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint16(data[76:], 100) // more characters than the file holds
			return data
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if info, err := parse(tt.data); err == nil {
				t.Errorf("parse() = %+v and no error, want an error", info)
			}
		})
	}
}

func TestParseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "link.lnk")
	if err := os.WriteFile(path, buildLink(flagRelative, "", `notepad.exe`, "", ""), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := Parse(path)
	if err != nil {
		t.Fatalf("Parse() failed: %v", err)
	}
	if info.TargetPath != "notepad.exe" {
		t.Errorf("TargetPath = %q, want %q", info.TargetPath, "notepad.exe")
	}
	if _, err := Parse(filepath.Join(t.TempDir(), "missing.lnk")); err == nil {
		t.Error("Parse() of a file that does not exist returned no error")
	}
}

func TestParseDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.lnk"), buildLink(flagRelative, "", `a.exe`, "", ""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.lnk"), []byte("not a link"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.txt"), []byte("not a link"), 0o644); err != nil {
		t.Fatal(err)
	}
	infos, err := ParseDir(dir)
	if err != nil {
		t.Fatalf("ParseDir() failed: %v", err)
	}
	if len(infos) != 1 || infos[0].TargetPath != "a.exe" {
		t.Errorf("ParseDir() = %+v, want the one good link", infos)
	}
}

func TestParseTestdata(t *testing.T) {
	path := filepath.Join("testdata", "notepad.lnk")
	info, err := Parse(path)
	if err != nil {
		t.Fatalf("Parse(%q) failed: %v", path, err)
	}
	if info.TargetPath != `..\notepad.exe` {
		t.Errorf("TargetPath = %q, want %q", info.TargetPath, `..\notepad.exe`)
	}
	if info.WorkingDir != `C:\Windows` {
		t.Errorf("WorkingDir = %q, want %q", info.WorkingDir, `C:\Windows`)
	}
}
