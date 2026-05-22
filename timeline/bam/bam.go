//go:build windows

// Package bam parses Background Activity Moderator (BAM) and Desktop Activity
// Moderator (DAM) execution records from the Windows registry. These entries
// record process execution timestamps per user.
package bam

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Entry represents a single BAM/DAM execution record.
type Entry struct {
	PID               uint64           `json:"pid,omitempty"`
	Path              string           `json:"path"`
	LastExecutionTime windows.Filetime `json:"last_execution_time"`
	OwnerSID          string           `json:"owner_sid"`
}

// bamEntrySize is the size of a single BAM/DAM entry in the registry binary
// value data on modern Windows (10 1809+).
const bamEntrySize = 32

const (
	bamKeyPath = `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings`
	damKeyPath = `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings`
)

// ParseFromSystem reads BAM or DAM execution records from the Windows registry.
// It first attempts to open the BAM key; if that does not exist, it falls back
// to the DAM key (used on newer Windows builds).
func ParseFromSystem() ([]Entry, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, bamKeyPath, registry.READ)
	if err != nil {
		// Fall back to DAM (Desktop Activity Moderator)
		key, err = registry.OpenKey(registry.LOCAL_MACHINE, damKeyPath, registry.READ)
		if err != nil {
			return nil, fmt.Errorf("open BAM/DAM key: %w", err)
		}
	}
	defer key.Close()

	sids, err := key.ReadSubKeyNames(0)
	if err != nil {
		return nil, fmt.Errorf("read SID subkeys: %w", err)
	}

	var entries []Entry
	for _, sid := range sids {
		sidEntries, err := readSIDEntries(key, sid)
		if err != nil {
			// Skip SIDs we cannot read rather than failing entirely
			continue
		}
		entries = append(entries, sidEntries...)
	}

	return entries, nil
}

// readSIDEntries reads all BAM/DAM entries for a single user SID subkey.
func readSIDEntries(parentKey registry.Key, sid string) ([]Entry, error) {
	sidKey, err := registry.OpenKey(parentKey, sid, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open SID key %s: %w", sid, err)
	}
	defer sidKey.Close()

	// Read all value names (these are hex-encoded path hashes on modern Windows)
	valueNames, err := sidKey.ReadValueNames(0)
	if err != nil {
		return nil, fmt.Errorf("read values for SID %s: %w", sid, err)
	}

	var entries []Entry
	for _, name := range valueNames {
		entry, err := parseEntry(sidKey, name, sid)
		if err != nil {
			continue
		}
		entries = append(entries, entry)
	}

	return entries, nil
}

// parseEntry reads and parses a single BAM/DAM binary value into an Entry.
func parseEntry(key registry.Key, valueName, ownerSID string) (Entry, error) {
	data, _, err := key.GetBinaryValue(valueName)
	if err != nil {
		return Entry{}, fmt.Errorf("read binary value %s: %w", valueName, err)
	}

	if len(data) < bamEntrySize {
		return Entry{}, fmt.Errorf("value %s: data too short (%d bytes, want %d)",
			valueName, len(data), bamEntrySize)
	}

	pid := binary.LittleEndian.Uint32(data[0:4])
	ftLow := binary.LittleEndian.Uint32(data[4:8])
	ftHigh := binary.LittleEndian.Uint32(data[8:12])

	return Entry{
		PID:  uint64(pid),
		Path: valueName,
		LastExecutionTime: windows.Filetime{
			LowDateTime:  ftLow,
			HighDateTime: ftHigh,
		},
		OwnerSID: ownerSID,
	}, nil
}
