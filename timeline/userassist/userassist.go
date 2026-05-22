//go:build windows

// Package userassist parses UserAssist registry entries from
// HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist.
// These entries record program execution counts and timestamps per user.
package userassist

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Entry represents a single UserAssist execution record.
type Entry struct {
	GUID        string           `json:"guid"`
	ProgramName string           `json:"program_name"` // ROT-13 decoded
	RawName     string           `json:"raw_name"`     // original ROT-13 encoded name
	RunCount    uint32           `json:"run_count"`
	LastRun     windows.Filetime `json:"last_run"`
	FocusCount  uint32           `json:"focus_count,omitempty"`
	FocusTime   uint32           `json:"focus_time,omitempty"`
}

const (
	userAssistKeyPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	minEntrySize      = 24
)

// ParseCurrentUser parses UserAssist entries from HKEY_CURRENT_USER.
func ParseCurrentUser() ([]Entry, error) {
	return Parse(registry.CURRENT_USER)
}

// Parse opens the UserAssist registry key under the given root key and
// enumerates all GUID subkeys and their Count value entries.
func Parse(key registry.Key) ([]Entry, error) {
	uaKey, err := registry.OpenKey(key, userAssistKeyPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open UserAssist key: %w", err)
	}
	defer uaKey.Close()

	guids, err := uaKey.ReadSubKeyNames(0)
	if err != nil {
		return nil, fmt.Errorf("read UserAssist GUID subkeys: %w", err)
	}

	var entries []Entry
	for _, guid := range guids {
		guidEntries, err := readGUIDEntries(uaKey, guid)
		if err != nil {
			// Skip GUIDs we cannot read rather than failing entirely
			continue
		}
		entries = append(entries, guidEntries...)
	}

	return entries, nil
}

// readGUIDEntries opens a GUID subkey's Count subkey and reads all values.
func readGUIDEntries(parentKey registry.Key, guid string) ([]Entry, error) {
	countKeyPath := guid + `\Count`
	countKey, err := registry.OpenKey(parentKey, countKeyPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open Count key for GUID %s: %w", guid, err)
	}
	defer countKey.Close()

	valueNames, err := countKey.ReadValueNames(0)
	if err != nil {
		return nil, fmt.Errorf("read value names for GUID %s: %w", guid, err)
	}

	var entries []Entry
	for _, rawName := range valueNames {
		data, _, err := countKey.GetBinaryValue(rawName)
		if err != nil {
			continue
		}
		entry := parseEntry(data, rawName, guid)
		entries = append(entries, entry)
	}

	return entries, nil
}

// parseEntry parses a raw UserAssist binary data blob into an Entry.
// Returns a partial entry (zero fields in missing data) if the binary
// data is too short; returns the decoded program name regardless.
func parseEntry(data []byte, rawName, guid string) Entry {
	e := Entry{
		RawName: rawName,
		GUID:    guid,
	}

	// Decode ROT-13 to get the program name
	e.ProgramName = rot13(rawName)

	if len(data) < minEntrySize {
		return e
	}

	e.RunCount = binary.LittleEndian.Uint32(data[0:4])

	e.LastRun = windows.Filetime{
		LowDateTime:  binary.LittleEndian.Uint32(data[4:8]),
		HighDateTime: binary.LittleEndian.Uint32(data[8:12]),
	}

	e.FocusCount = binary.LittleEndian.Uint32(data[12:16])
	e.FocusTime = binary.LittleEndian.Uint32(data[16:20])

	return e
}

// rot13 decodes a ROT-13 encoded string. ROT-13 shifts A-Z and a-z
// by 13 positions each. Non-alphabetic characters are preserved as-is.
func rot13(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'M':
			c += 13
		case c >= 'N' && c <= 'Z':
			c -= 13
		case c >= 'a' && c <= 'm':
			c += 13
		case c >= 'n' && c <= 'z':
			c -= 13
		}
		b.WriteByte(c)
	}
	return b.String()
}
