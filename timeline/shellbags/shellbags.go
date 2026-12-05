//go:build windows

// Package shellbags parses Shellbags (BagMRU) registry entries from
// HKCU\Software\Microsoft\Windows\Shell\BagMRU. These entries record
// folder view settings and navigation history. The package reports the slot
// path that the BagMRU keys form and the timestamps that it can read; it does
// not decode the shell item identifiers into file system paths yet.
package shellbags

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"time"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows/registry"
)

// Entry represents a single shellbag entry from the BagMRU registry key.
type Entry struct {
	// Path is the path of the BagMRU subkeys, such as `0\1\2`, not the path
	// of a file system folder. The package does not decode the shell item
	// identifiers yet.
	Path     string    `json:"path"`
	Modified time.Time `json:"modified"`
	Created  time.Time `json:"created"`
	Accessed time.Time `json:"accessed"`
	Slot     uint32    `json:"slot"`
}

const (
	bagMRUKeyPath = `Software\Microsoft\Windows\Shell\BagMRU`
	maxDepth      = 20
)

// ParseMru opens the BagMRU registry key under HKEY_CURRENT_USER and
// recursively traverses all subkeys to extract shellbag entries.
func ParseMru() ([]Entry, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, bagMRUKeyPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open BagMRU key: %w", err)
	}
	defer key.Close()

	var entries []Entry
	if err := walkKey(key, "", &entries, 0); err != nil {
		return nil, fmt.Errorf("walk BagMRU tree: %w", err)
	}

	return entries, nil
}

// walkKey recursively traverses BagMRU subkeys, collecting shellbag entries.
// It skips subkeys that cannot be opened and stops recursion at maxDepth.
func walkKey(key registry.Key, parentPath string, entries *[]Entry, depth int) error {
	if depth > maxDepth {
		return nil
	}

	subKeyNames, err := key.ReadSubKeyNames(0)
	if err != nil {
		return nil
	}

	for _, name := range subKeyNames {
		subKey, err := registry.OpenKey(key, name, registry.READ)
		if err != nil {
			continue
		}

		// Build the current path by concatenating parent path and subkey name.
		// The subkey name serves as the folder name at this tree level.
		currentPath := name
		if parentPath != "" {
			currentPath = parentPath + `\` + name
		}

		// The default value, which has no name, holds the shellbag blob.
		data, _, err := subKey.GetBinaryValue("")
		if err == nil {
			entry := parseEntry(data, currentPath, name)
			*entries = append(*entries, entry)
		}

		// Recurse into child subkeys to discover nested entries.
		_ = walkKey(subKey, currentPath, entries, depth+1)

		subKey.Close()
	}

	return nil
}

// parseEntry parses a raw shellbag binary blob into an Entry.
// The timestamps are a best effort: a zero time means that the blob does
// not record it.
// The shellbag format varies significantly across Windows versions, so this
// attempts known common offsets for Modified, Created, and Accessed times.
func parseEntry(data []byte, path, slotName string) Entry {
	e := Entry{
		Path: path,
	}

	// Try to parse slot number from the subkey name.
	if slot, err := strconv.ParseUint(slotName, 10, 32); err == nil {
		e.Slot = uint32(slot)
	}

	// Best-effort timestamp extraction from the binary blob.
	// Shellbag format varies by Windows version; we attempt common offsets.
	if len(data) >= 24 {
		e.Modified = winapi.FiletimeWordsToTime(
			binary.LittleEndian.Uint32(data[8:12]),
			binary.LittleEndian.Uint32(data[12:16]),
		)
		e.Created = winapi.FiletimeWordsToTime(
			binary.LittleEndian.Uint32(data[16:20]),
			binary.LittleEndian.Uint32(data[20:24]),
		)
	}
	if len(data) >= 32 {
		e.Accessed = winapi.FiletimeWordsToTime(
			binary.LittleEndian.Uint32(data[24:28]),
			binary.LittleEndian.Uint32(data[28:32]),
		)
	}

	return e
}
