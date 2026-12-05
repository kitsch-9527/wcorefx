//go:build windows

package process

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"github.com/kitsch-9527/wcorefx/sysinfo"
)

func TestStats(t *testing.T) {
	skipBefore(t, 6, 0, "the form in which the kernel reports the statistics of a process")

	stats, err := Stats()
	if err != nil {
		t.Fatalf("Stats() failed: %v", err)
	}

	var self *Stat
	for i := range stats {
		// The idle process has the ID zero and is not a process.
		if stats[i].PID == 0 {
			t.Error("Stats() lists the idle process")
		}
		if stats[i].PID == uint32(os.Getpid()) {
			self = &stats[i]
		}
	}
	if self == nil {
		t.Fatalf("Stats() does not list the test process, %d", os.Getpid())
	}
	if self.ThreadCount == 0 {
		t.Errorf("ThreadCount of the test process = %d, want at least one", self.ThreadCount)
	}
	if self.HandleCount == 0 {
		t.Errorf("HandleCount of the test process = %d, want at least one", self.HandleCount)
	}
	if self.CreateTime.IsZero() || self.CreateTime.After(time.Now()) {
		t.Errorf("CreateTime of the test process = %v, want a time in the past", self.CreateTime)
	}
	if self.Kernel < 0 || self.User < 0 {
		t.Errorf("Kernel and User of the test process = %v and %v, want no negative time", self.Kernel, self.User)
	}

	// Windows 8 has the kernel report the path of the image. Before, it
	// reports the file name cut to fifteen characters.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	version, err := sysinfo.OSVersion()
	if err != nil {
		t.Fatal(err)
	}
	if version.AtLeast(6, 2, 0) && !strings.EqualFold(self.Name, filepath.Base(exe)) {
		t.Errorf("Name of the test process = %q, want %q", self.Name, filepath.Base(exe))
	}
}

func TestParseStats(t *testing.T) {
	// A list of two records behind each other, the image name of the first
	// record behind it, and a record for the idle process in the middle.
	const created = 129079947400000000 // 2010-01-15T02:05:40Z in units of 100 ns
	image := utf16.Encode([]rune(`\Device\HarddiskVolume1\Windows\system.exe`))
	size := int(unsafe.Sizeof(systemProcessInfo{}))
	// A record starts where the one before it says, and Windows aligns
	// every record to eight bytes, as the fields of a record need.
	systemSize := (size + 2*len(image) + 7) &^ 7
	buffer := make([]byte, systemSize+2*size)

	system := (*systemProcessInfo)(unsafe.Pointer(&buffer[0]))
	system.NextEntryOffset = uint32(systemSize)
	system.NumberOfThreads = 7
	system.HandleCount = 100
	binary.LittleEndian.PutUint64(system.CreateTime[:], created)
	binary.LittleEndian.PutUint64(system.KernelTime[:], 500)
	binary.LittleEndian.PutUint64(system.UserTime[:], 1000)
	binary.LittleEndian.PutUint64(system.ReadOperationCount[:], 9)
	binary.LittleEndian.PutUint64(system.WriteTransferCount[:], 4096)
	system.ImageName = winapi.UnicodeString{
		Length:        uint16(2 * len(image)),
		MaximumLength: uint16(2*len(image) + 2),
		Buffer:        (*uint16)(unsafe.Pointer(&buffer[size])),
	}
	for i, unit := range image {
		binary.LittleEndian.PutUint16(buffer[size+2*i:], unit)
	}
	system.UniqueProcessID = 4

	// The idle process has the ID zero, and the result leaves it out.
	idle := (*systemProcessInfo)(unsafe.Pointer(&buffer[systemSize]))
	idle.NextEntryOffset = uint32(size)
	idle.NumberOfThreads = 3

	child := (*systemProcessInfo)(unsafe.Pointer(&buffer[systemSize+size]))
	child.NumberOfThreads = 1
	child.UniqueProcessID = 1000
	child.InheritedFromUniqueProcessID = 4
	child.SessionID = 1

	want := []Stat{
		{
			PID:         4,
			Name:        "system.exe",
			ImagePath:   `\Device\HarddiskVolume1\Windows\system.exe`,
			ThreadCount: 7,
			HandleCount: 100,
			CreateTime:  time.Date(2010, time.January, 15, 2, 5, 40, 0, time.UTC),
			Kernel:      50 * time.Microsecond,
			User:        100 * time.Microsecond,
			IO:          IOCounters{ReadOperations: 9, WriteBytes: 4096},
		},
		{PID: 1000, ParentPID: 4, SessionID: 1, ThreadCount: 1},
	}
	stats, err := parseStats(buffer)
	if err != nil {
		t.Fatalf("parseStats() failed: %v", err)
	}
	if len(stats) != len(want) {
		t.Fatalf("parseStats() returned %d stats, want %d", len(stats), len(want))
	}
	for i := range want {
		if !statEquals(stats[i], want[i]) {
			t.Errorf("parseStats() gave %+v for record %d, want %+v", stats[i], i, want[i])
		}
	}
}

// statEquals reports whether two stats say the same, times by the moment.
func statEquals(a, b Stat) bool {
	return a.PID == b.PID && a.ParentPID == b.ParentPID && a.Name == b.Name &&
		a.ImagePath == b.ImagePath && a.SessionID == b.SessionID && a.ThreadCount == b.ThreadCount &&
		a.HandleCount == b.HandleCount && a.CreateTime.Equal(b.CreateTime) &&
		a.Kernel == b.Kernel && a.User == b.User && a.IO == b.IO
}

func TestParseStatsInvalid(t *testing.T) {
	size := uint32(unsafe.Sizeof(systemProcessInfo{}))
	tests := []struct {
		name   string
		length int
		next   uint32
		want   string
	}{
		{"a buffer shorter than a record", int(size) - 1, 0, "does not fit"},
		{"a last record that does not fit", 2 * int(size), size + 1, "does not fit"},
		{"a distance beyond the buffer", 2 * int(size), 0x80000000, "does not fit"},
		{"a distance shorter than a record", 3 * int(size), 1, "not a record"},
		{"a distance that leaves a record unaligned", 3 * int(size), uint32(size) + uint32(unsafe.Alignof(systemProcessInfo{}))/2, "not a record"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buffer := make([]byte, tt.length)
			if tt.length >= int(size) {
				(*systemProcessInfo)(unsafe.Pointer(&buffer[0])).NextEntryOffset = tt.next
			}
			stats, err := parseStats(buffer)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("parseStats() returned %v and %v, want an error that says %q", stats, err, tt.want)
			}
		})
	}
}

func TestImageName(t *testing.T) {
	tests := []struct {
		name     string
		image    string
		wantName string
		wantPath string
	}{
		{"no name", "", "", ""},
		{"a file name alone", "system.exe", "system.exe", ""},
		{"a path of the kernel", `\Device\HarddiskVolume1\Windows\system.exe`, "system.exe", `\Device\HarddiskVolume1\Windows\system.exe`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			units := utf16.Encode([]rune(tt.image))
			buffer := make([]byte, 8+2*len(units))
			for i, unit := range units {
				binary.LittleEndian.PutUint16(buffer[8+2*i:], unit)
			}
			name := winapi.UnicodeString{Length: uint16(2 * len(units))}
			if len(units) > 0 {
				name.Buffer = (*uint16)(unsafe.Pointer(&buffer[8]))
			}
			gotName, gotPath := imageName(name, buffer)
			if gotName != tt.wantName || gotPath != tt.wantPath {
				t.Errorf("imageName(%q) = %q, %q; want %q, %q", tt.image, gotName, gotPath, tt.wantName, tt.wantPath)
			}
		})
	}
}
