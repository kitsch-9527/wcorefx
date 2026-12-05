//go:build windows

// Package prefetch parses Windows Prefetch (.pf) files. These files record
// application startup information including execution count, last run times,
// and referenced files. Supports PF30 (Windows 10+) and PF10 (Windows 7/8/8.1)
// formats.
package prefetch

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// Info represents parsed metadata from a Windows Prefetch (.pf) file.
type Info struct {
	Executable string    `json:"executable"`
	RunCount   uint32    `json:"run_count"`
	LastRun    time.Time `json:"last_run"`
	Created    time.Time `json:"created"`
	Path       string    `json:"path,omitempty"`
	FilesCount uint32    `json:"files_count,omitempty"`
}

// Magic signatures and version constants for .pf file format detection.
const (
	sccaMagic = "\x53\x43\x43\x41" // "SCCA"

	pf30Version   = 0x1A // Windows 10+
	pf10Version   = 0x17 // Windows 8
	pf10v2Version = 0x1C // Windows 8.1
)

// Minimum valid .pf file size. Real files are much larger (typically >4KB),
// but the header portion we parse starts at offset 16 and runs through the
// created timestamp at offset 104.
const minPfSize = 120

// Offsets for PF30 (Windows 10+) format.
const (
	pf30NameOffset     = 16
	pf30NameLength     = 60
	pf30RunCountOffset = 72
	pf30LastRunOffset  = 80
	pf30CreatedOffset  = 104
)

// Offsets for PF10 (Windows 8/8.1) format.
const (
	pf10RunCountOffset = 64
	pf10LastRunOffset  = 80
	pf10CreatedOffset  = 96
)

// ParseFile reads a single .pf file and returns parsed metadata.
// Returns an error if the file cannot be read, is too small, lacks the
// valid "SCCA" signature, or has an unrecognised version. For unrecognised
// versions, a partial Info is returned alongside the error.
func ParseFile(path string) (*Info, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read prefetch file: %w", err)
	}
	return parse(data, path)
}

// parse reads the content of a prefetch file that lies at path.
func parse(data []byte, path string) (*Info, error) {
	if len(data) < minPfSize {
		return nil, fmt.Errorf(
			"prefetch file too small: %d bytes (minimum %d)",
			len(data), minPfSize,
		)
	}

	sig := string(data[8:12])
	if sig != sccaMagic {
		return nil, fmt.Errorf("invalid signature: got %x, expected SCCA", data[8:12])
	}

	version := binary.LittleEndian.Uint32(data[4:8])

	// Extract the executable name (60-byte null-terminated ASCII at offset 16).
	name := nullTerminatedString(data[pf30NameOffset : pf30NameOffset+pf30NameLength])

	info := &Info{
		Executable: name,
		Path:       path,
	}

	switch version {
	case pf30Version:
		parsePF30(data, info)
	case pf10Version, pf10v2Version:
		parsePF10(data, info)
	default:
		// Return partial Info with an error for unknown versions so callers
		// can still get the executable name and path.
		return info, fmt.Errorf("unknown prefetch version: 0x%X", version)
	}

	return info, nil
}

// parsePF30 extracts fields from a PF30-format (Windows 10+) .pf file, which
// has at least minPfSize bytes.
func parsePF30(data []byte, info *Info) {
	if len(data) < pf30CreatedOffset+8 {
		return
	}
	info.RunCount = binary.LittleEndian.Uint32(data[pf30RunCountOffset : pf30RunCountOffset+4])

	info.LastRun = winapi.FiletimeWordsToTime(
		binary.LittleEndian.Uint32(data[pf30LastRunOffset:pf30LastRunOffset+4]),
		binary.LittleEndian.Uint32(data[pf30LastRunOffset+4:pf30LastRunOffset+8]),
	)

	info.Created = winapi.FiletimeWordsToTime(
		binary.LittleEndian.Uint32(data[pf30CreatedOffset:pf30CreatedOffset+4]),
		binary.LittleEndian.Uint32(data[pf30CreatedOffset+4:pf30CreatedOffset+8]),
	)

	// Files count is at a variable offset depending on the version. For PF30
	// it is typically found at a specific location after the header, but we
	// leave it as zero (omitempty) for now to avoid brittle parsing.
}

// parsePF10 extracts fields from a PF10-format (Windows 8/8.1) .pf file,
// which has at least minPfSize bytes.
func parsePF10(data []byte, info *Info) {
	if len(data) < pf10CreatedOffset+8 {
		return
	}
	info.RunCount = binary.LittleEndian.Uint32(data[pf10RunCountOffset : pf10RunCountOffset+4])

	info.LastRun = winapi.FiletimeWordsToTime(
		binary.LittleEndian.Uint32(data[pf10LastRunOffset:pf10LastRunOffset+4]),
		binary.LittleEndian.Uint32(data[pf10LastRunOffset+4:pf10LastRunOffset+8]),
	)

	info.Created = winapi.FiletimeWordsToTime(
		binary.LittleEndian.Uint32(data[pf10CreatedOffset:pf10CreatedOffset+4]),
		binary.LittleEndian.Uint32(data[pf10CreatedOffset+4:pf10CreatedOffset+8]),
	)
}

// ParseDir reads all .pf files in a given directory and returns their parsed
// metadata. Files that cannot be parsed are silently skipped.
func ParseDir(dir string) ([]Info, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read prefetch directory: %w", err)
	}

	var results []Info
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if filepath.Ext(entry.Name()) != ".pf" {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		info, err := ParseFile(fullPath)
		if err != nil {
			// Skip unparseable entries gracefully
			continue
		}
		if info != nil {
			results = append(results, *info)
		}
	}

	return results, nil
}

// ParseSystem reads all .pf files from the system Prefetch directory
// (%WINDIR%\Prefetch).
func ParseSystem() ([]Info, error) {
	windir := os.Getenv("WINDIR")
	if windir == "" {
		return nil, fmt.Errorf("WINDIR environment variable not set")
	}
	return ParseDir(filepath.Join(windir, "Prefetch"))
}

// nullTerminatedString extracts a null-terminated ASCII string from a byte
// slice. Returns an empty string if the first byte is already the terminator.
func nullTerminatedString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
