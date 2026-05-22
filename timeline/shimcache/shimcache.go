//go:build windows

// Package shimcache parses the Application Compatibility Cache (Shimcache) from
// the Windows registry. This artifact records recently executed program paths and
// their last modified timestamps. Supports Windows 10+ (32-byte entries with
// indirect path pointers) and Windows 8/8.1 (entries with inline paths).
package shimcache

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Entry represents a single Shimcache record.
type Entry struct {
	Path         string           `json:"path"`
	LastModified windows.Filetime `json:"last_modified"`
}

const (
	shimcacheKeyPath = `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`

	// win10EntrySize is the size of each entry in the Windows 10+ format (32
	// bytes with indirect path pointers).
	win10EntrySize = 32

	// win8InlinePathLen is the size of the inline path buffer in the Windows 8/8.1
	// format (260 UTF-16LE code units = 520 bytes).
	win8InlinePathLen = 520

	// win8EntrySize is the total size of each entry in the Windows 8/8.1 format
	// (520 bytes path + 8 bytes FILETIME).
	win8EntrySize = win8InlinePathLen + 8 // 528
)

// ParseFromSystem reads Shimcache entries from the live system registry
// (HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache).
// It first attempts to read the "AppCompatCache" value; if that fails it
// falls back to "AppCompatCacheValue".
func ParseFromSystem() ([]Entry, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, shimcacheKeyPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open AppCompatCache key: %w", err)
	}
	defer key.Close()

	data, _, err := key.GetBinaryValue("AppCompatCache")
	if err != nil {
		// Fall back to AppCompatCacheValue (used on some Windows versions)
		data, _, err = key.GetBinaryValue("AppCompatCacheValue")
		if err != nil {
			return nil, fmt.Errorf("read AppCompatCache value: %w", err)
		}
	}

	return parseBlob(data), nil
}

// ParseFromHive parses Shimcache entries from an offline SYSTEM registry hive.
// Not yet implemented.
func ParseFromHive(hivePath string) ([]Entry, error) {
	return nil, fmt.Errorf("offline hive parsing not yet implemented")
}

// parseBlob determines the Shimcache format from the raw binary blob and
// returns the parsed entries. It tries the Windows 10+ format first (32-byte
// entries with indirect path pointers); if that yields no valid entries it
// falls back to the Windows 8/8.1 inline-path format.
func parseBlob(data []byte) []Entry {
	if len(data) < 8 {
		return nil
	}

	count := int(binary.LittleEndian.Uint32(data[0:4]))
	if count <= 0 || count > 5000 {
		return nil
	}

	// Attempt Windows 10+ format (32-byte entries with indirect path pointers).
	entries := parseWin10(data, count)
	if len(entries) > 0 {
		return entries
	}

	// Fall back to Windows 8/8.1 format (inline paths).
	return parseWin8(data, count)
}

// parseWin10 attempts to parse the blob as the Windows 10+ Shimcache format.
// Each entry is 32 bytes with indirect pointers to the path string stored
// elsewhere in the blob.
func parseWin10(data []byte, count int) []Entry {
	entryAreaEnd := 4 + count*win10EntrySize
	if entryAreaEnd > len(data) {
		return nil
	}

	var entries []Entry
	for i := 0; i < count; i++ {
		off := 4 + i*win10EntrySize

		pathOff := int(binary.LittleEndian.Uint32(data[off : off+4]))
		pathSize := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))

		// Validate offset and size are within blob bounds.
		if pathOff < entryAreaEnd || pathOff+pathSize > len(data) || pathSize <= 0 {
			continue
		}

		// Path must have at least a UTF-16LE null terminator (2 bytes).
		if pathSize < 2 {
			continue
		}

		path := decodeUTF16NullTerminated(data[pathOff : pathOff+pathSize])
		if path == "" {
			continue
		}

		e := Entry{
			Path: path,
			LastModified: windows.Filetime{
				LowDateTime:  binary.LittleEndian.Uint32(data[off+8 : off+12]),
				HighDateTime: binary.LittleEndian.Uint32(data[off+12 : off+16]),
			},
		}
		entries = append(entries, e)
	}

	return entries
}

// parseWin8 parses the blob as the Windows 8/8.1 Shimcache format. Each entry
// contains an inline 520-byte (260 UTF-16LE character) path buffer followed by
// an 8-byte FILETIME.
func parseWin8(data []byte, count int) []Entry {
	if 4+count*win8EntrySize > len(data) {
		return nil
	}

	var entries []Entry
	for i := 0; i < count; i++ {
		off := 4 + i*win8EntrySize

		path := decodeUTF16NullTerminated(data[off : off+win8InlinePathLen])
		if path == "" {
			continue
		}

		e := Entry{
			Path: path,
			LastModified: windows.Filetime{
				LowDateTime:  binary.LittleEndian.Uint32(data[off+win8InlinePathLen : off+win8InlinePathLen+4]),
				HighDateTime: binary.LittleEndian.Uint32(data[off+win8InlinePathLen+4 : off+win8InlinePathLen+8]),
			},
		}
		entries = append(entries, e)
	}

	return entries
}

// decodeUTF16NullTerminated decodes a UTF-16LE byte slice to a Go string,
// stopping at the first null character.
func decodeUTF16NullTerminated(b []byte) string {
	// Find null terminator (two zero bytes for UTF-16LE).
	end := len(b)
	for i := 0; i < len(b)-1; i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			end = i
			break
		}
	}

	if end == 0 {
		return ""
	}

	// Ensure we only process complete uint16 pairs.
	pairs := end / 2
	codePoints := make([]uint16, pairs)
	for i := 0; i < pairs; i++ {
		codePoints[i] = binary.LittleEndian.Uint16(b[i*2:])
	}

	return string(utf16.Decode(codePoints))
}
