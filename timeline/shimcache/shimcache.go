//go:build windows

// Package shimcache parses the Application Compatibility Cache (Shimcache) from
// the Windows registry. This artifact records recently executed program paths and
// their last modified timestamps. Supports Windows 10+ (32-byte entries with
// indirect path pointers), Windows 7/Vista (552-byte entries with inline paths),
// and Windows 8/8.1 (528-byte entries with inline paths).
package shimcache

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unicode/utf16"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows/registry"
)

// ErrUnsupported reports that the package cannot read the input.
// ParseFromHive reports it until the package parses offline hives.
var ErrUnsupported = errors.New("offline hive parsing is not implemented")

// Entry represents a single Shimcache record.
type Entry struct {
	Path         string    `json:"path"`
	LastModified time.Time `json:"last_modified"`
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

	// win7EntrySize is the total size of each entry in the Windows 7/Vista format
	// (520 bytes inline path + 8 bytes FILETIME + 24 bytes extra metadata).
	win7EntrySize = 552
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
// The package does not parse hives yet; it reports ErrUnsupported.
func ParseFromHive(hivePath string) ([]Entry, error) {
	return nil, fmt.Errorf("parse %s: %w", hivePath, ErrUnsupported)
}

// parseBlob determines the Shimcache format from the raw binary blob and
// returns the parsed entries. It tries the Windows 10+ format first (32-byte
// entries with indirect path pointers). If that yields no valid entries it
// tries the Windows 7 inline-path format (552-byte entries), then the
// Windows 8/8.1 inline-path format (528-byte entries). Win7 is tried before
// Win8 because Win7 entry size > Win8 entry size; parseWin8 would pass the
// size check for Win7 blobs and return partial (incorrect) results.
func parseBlob(data []byte) []Entry {
	if len(data) < 8 {
		return nil
	}

	count := int(binary.LittleEndian.Uint32(data[0:4]))
	if count <= 0 || count > 5000 {
		return nil
	}

	// Windows 10+ format (32-byte entries with indirect path pointers).
	if entries := parseWin10(data, count); len(entries) > 0 {
		return entries
	}

	// Windows 7/Vista format (552-byte entries with inline paths).
	if entries := parseWin7(data, count); len(entries) > 0 {
		return entries
	}

	// Windows 8/8.1 format (528-byte entries with inline paths).
	return parseWin8(data, count)
}

// parseWin7 parses the Windows 7/Vista Shimcache format. Each entry is 552
// bytes: 520 bytes inline UTF-16LE path, 8 bytes FILETIME, and 24 bytes of
// extra metadata.
func parseWin7(data []byte, count int) []Entry {
	return parseInlineEntries(data, count, win7EntrySize)
}

// parseInlineEntries is a shared parser for inline-path Shimcache formats
// (Win7 552-byte and Win8/8.1 528-byte). The entrySize parameter controls
// the stride between consecutive entries.
func parseInlineEntries(data []byte, count int, entrySize int) []Entry {
	if 4+count*entrySize > len(data) {
		return nil
	}

	var entries []Entry
	for i := 0; i < count; i++ {
		off := 4 + i*entrySize

		path := decodeUTF16NullTerminated(data[off : off+win8InlinePathLen])
		if path == "" {
			continue
		}

		entries = append(entries, Entry{
			Path: path,
			LastModified: winapi.FiletimeWordsToTime(
				binary.LittleEndian.Uint32(data[off+win8InlinePathLen:off+win8InlinePathLen+4]),
				binary.LittleEndian.Uint32(data[off+win8InlinePathLen+4:off+win8InlinePathLen+8]),
			),
		})
	}

	return entries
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
			LastModified: winapi.FiletimeWordsToTime(
				binary.LittleEndian.Uint32(data[off+8:off+12]),
				binary.LittleEndian.Uint32(data[off+12:off+16]),
			),
		}
		entries = append(entries, e)
	}

	return entries
}

// parseWin8 parses the blob as the Windows 8/8.1 Shimcache format. Each entry
// contains an inline 520-byte (260 UTF-16LE character) path buffer followed by
// an 8-byte FILETIME.
func parseWin8(data []byte, count int) []Entry {
	return parseInlineEntries(data, count, win8EntrySize)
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
