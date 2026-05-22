//go:build windows

// Package amcache parses the Amcache.hve registry hive for file execution
// artifacts. Amcache records metadata about executed programs including file
// paths, sizes, SHA1 hashes, and timestamps. It is a rich source of forensic
// evidence for program execution on Windows 10+.
//
// This implementation reads from the live registry when the Amcache hive is
// loaded by the system. Full offline CMHb hive parsing is not yet implemented.
package amcache

import (
	"encoding/binary"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Entry represents a single Amcache file or application record.
type Entry struct {
	Path         string           `json:"path"`
	Name         string           `json:"name"`
	Size         int64            `json:"size,omitempty"`
	SHA1         string           `json:"sha1,omitempty"`
	LastModified windows.Filetime `json:"last_modified"`
	Created      windows.Filetime `json:"created"`
	CompileTime  windows.Filetime `json:"compile_time,omitempty"`
	ProgramID    string           `json:"program_id,omitempty"`
}

const (
	// amcacheKeyPath is the live registry mount point for the Amcache hive
	// when loaded by the system.
	amcacheKeyPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Amcache`

	// inventoryAppFile is the subkey under Amcache containing per-file entries.
	inventoryAppFile = `InventoryApplicationFile`

	// inventoryApplication is the subkey under Amcache containing per-application
	// entries with metadata like publisher, version, and install date.
	inventoryApplication = `InventoryApplication`
)

// Parse reads Amcache entries from the live system registry. If the Amcache
// hive is not accessible via the live registry, it returns a descriptive error
// indicating that offline CMHb hive parsing is not yet implemented.
//
// The hivePath parameter is accepted for future use when offline hive parsing
// is implemented. Currently, entries are read from the live registry path
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Amcache.
func Parse(hivePath string) ([]Entry, error) {
	// Attempt to open the Amcache key in the live registry.
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, amcacheKeyPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("Amcache hive not accessible (try live registry at HKLM\\%s): %w; offline CMHb hive parsing not yet implemented", amcacheKeyPath, err)
	}
	defer key.Close()

	// Read file entries from InventoryApplicationFile.
	entries, err := readInventoryApplicationFile(key)
	if err != nil {
		return nil, fmt.Errorf("read InventoryApplicationFile: %w", err)
	}

	// Optionally enrich with application names from InventoryApplication.
	// This is best-effort; failures are non-fatal.
	enrichWithApplicationNames(key, entries)

	return entries, nil
}

// readInventoryApplicationFile enumerates file entries under the
// InventoryApplicationFile subkey and parses each into an Entry.
func readInventoryApplicationFile(parentKey registry.Key) ([]Entry, error) {
	fileKey, err := registry.OpenKey(parentKey, inventoryAppFile, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open %s subkey: %w", inventoryAppFile, err)
	}
	defer fileKey.Close()

	subKeys, err := fileKey.ReadSubKeyNames(0)
	if err != nil {
		return nil, fmt.Errorf("enumerate subkeys: %w", err)
	}

	var entries []Entry
	for _, sk := range subKeys {
		e, err := readFileEntry(fileKey, sk)
		if err != nil {
			// Skip entries we cannot read.
			continue
		}
		entries = append(entries, e)
	}

	return entries, nil
}

// readFileEntry opens a single subkey under InventoryApplicationFile and reads
// all available values into an Entry.
func readFileEntry(parentKey registry.Key, subKeyName string) (Entry, error) {
	subKey, err := registry.OpenKey(parentKey, subKeyName, registry.READ)
	if err != nil {
		return Entry{}, err
	}
	defer subKey.Close()

	e := Entry{
		ProgramID: subKeyName,
	}

	if path, _, err := subKey.GetStringValue("Path"); err == nil {
		e.Path = path
	}

	if longName, _, err := subKey.GetStringValue("LongName"); err == nil {
		e.Name = longName
	} else if e.Path != "" {
		e.Name = filepath.Base(e.Path)
	} else {
		e.Name = subKeyName
	}

	if sha1, _, err := subKey.GetStringValue("SHA1Hash"); err == nil {
		e.SHA1 = sha1
	}

	// Size may be stored as REG_QWORD (GetIntegerValue) or REG_DWORD.
	if size, _, err := subKey.GetIntegerValue("Size"); err == nil {
		e.Size = int64(size)
	}

	// Parse FILETIME binary values (8-byte blobs).
	e.LastModified = readFiletimeValue(subKey, "LastModifiedTime")
	e.Created = readFiletimeValue(subKey, "CreationTime")
	e.CompileTime = readFiletimeValue(subKey, "CompileTime")

	return e, nil
}

// readFiletimeValue reads an 8-byte FILETIME binary value from a registry key.
// Returns a zero Filetime if the value is missing or invalid.
func readFiletimeValue(key registry.Key, valueName string) windows.Filetime {
	data, _, err := key.GetBinaryValue(valueName)
	if err != nil || len(data) < 8 {
		return windows.Filetime{}
	}
	return windows.Filetime{
		LowDateTime:  binary.LittleEndian.Uint32(data[0:4]),
		HighDateTime: binary.LittleEndian.Uint32(data[4:8]),
	}
}

// enrichWithApplicationNames attempts to cross-reference application names
// from InventoryApplication by matching the ProgramID (subkey name) from
// InventoryApplicationFile entries. This is best-effort.
func enrichWithApplicationNames(parentKey registry.Key, entries []Entry) {
	appKey, err := registry.OpenKey(parentKey, inventoryApplication, registry.READ)
	if err != nil {
		return
	}
	defer appKey.Close()

	// Build a map of program ID -> application name.
	appNames := make(map[string]string)
	subKeys, err := appKey.ReadSubKeyNames(0)
	if err != nil {
		return
	}
	for _, sk := range subKeys {
		subKey, err := registry.OpenKey(appKey, sk, registry.READ)
		if err != nil {
			continue
		}
		if name, _, err := subKey.GetStringValue("Name"); err == nil {
			appNames[sk] = name
		}
		subKey.Close()
	}

	// Apply names to entries where Name is empty and the ProgramID matches.
	for i := range entries {
		if entries[i].Name == "" {
			if name, ok := appNames[entries[i].ProgramID]; ok {
				entries[i].Name = name
			}
		}
	}
}
