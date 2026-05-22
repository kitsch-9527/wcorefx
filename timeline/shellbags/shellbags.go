//go:build windows

// Package shellbags parses Shellbags (BagMRU) registry entries from
// HKCU\Software\Microsoft\Windows\Shell\BagMRU. These entries record
// folder view settings and navigation history, providing insight into
// directories and files the user has browsed via Explorer.
package shellbags

import (
	"encoding/binary"
	"fmt"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Entry represents a single shellbag entry from the BagMRU registry key.
type Entry struct {
	Path     string           `json:"path"`
	Modified windows.Filetime `json:"modified"`
	Created  windows.Filetime `json:"created"`
	Accessed windows.Filetime `json:"accessed"`
	Slot     uint32           `json:"slot"`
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

		// Read the default (unnamed) value — the shellbag binary blob.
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
// Timestamps are best-effort — zero Filetime values indicate unavailable data.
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
		e.Modified = windows.Filetime{
			LowDateTime:  binary.LittleEndian.Uint32(data[8:12]),
			HighDateTime: binary.LittleEndian.Uint32(data[12:16]),
		}
		e.Created = windows.Filetime{
			LowDateTime:  binary.LittleEndian.Uint32(data[16:20]),
			HighDateTime: binary.LittleEndian.Uint32(data[20:24]),
		}
	}
	if len(data) >= 32 {
		e.Accessed = windows.Filetime{
			LowDateTime:  binary.LittleEndian.Uint32(data[24:28]),
			HighDateTime: binary.LittleEndian.Uint32(data[28:32]),
		}
	}

	return e
}
