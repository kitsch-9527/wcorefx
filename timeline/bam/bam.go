//go:build windows

// Package bam parses Background Activity Moderator (BAM) and Desktop Activity
// Moderator (DAM) execution records from the Windows registry. These entries
// record process execution timestamps per user.
//
// BAM/DAM were introduced in Windows 10 1809+. On earlier Windows versions
// ParseFromSystem returns an error indicating the minimum required version.
package bam

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows/registry"
)

// ErrUnsupported reports that the version of Windows does not have BAM or
// DAM.
var ErrUnsupported = errors.New("not supported on this version of Windows")

// Entry represents a single BAM/DAM execution record.
type Entry struct {
	PID               uint32    `json:"pid,omitempty"`
	Path              string    `json:"path"`
	LastExecutionTime time.Time `json:"last_execution_time"`
	OwnerSID          string    `json:"owner_sid"`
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
			return nil, fmt.Errorf("open the BAM and DAM keys: %w: Windows 10 1809 introduced them", ErrUnsupported)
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
		data, _, err := sidKey.GetBinaryValue(name)
		if err != nil {
			continue
		}
		entry := parseEntry(data, name, sid)
		entries = append(entries, entry)
	}

	return entries, nil
}

// parseEntry parses a raw BAM/DAM binary data blob into an Entry.
// Always populates the Path and OwnerSID from the caller-provided metadata.
// Returns partial entry (PID=0, zero timestamp) if the binary data is too short.
func parseEntry(data []byte, valueName, ownerSID string) Entry {
	e := Entry{
		Path:     valueName,
		OwnerSID: ownerSID,
	}

	if len(data) < bamEntrySize {
		return e
	}

	e.PID = binary.LittleEndian.Uint32(data[0:4])

	e.LastExecutionTime = winapi.FiletimeWordsToTime(
		binary.LittleEndian.Uint32(data[4:8]),
		binary.LittleEndian.Uint32(data[8:12]),
	)

	return e
}
