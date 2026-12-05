//go:build windows

package bam

import (
	"encoding/binary"
	"testing"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

func TestParseFromSystem(t *testing.T) {
	entries, err := ParseFromSystem()
	if err != nil {
		t.Fatalf("ParseFromSystem() error = %v", err)
	}
	t.Logf("Found %d BAM entries", len(entries))
	for _, e := range entries {
		if e.Path == "" {
			t.Error("BAM entry with empty Path")
		}
	}
}

func TestParseEntry_Valid(t *testing.T) {
	// Simulate a 32-byte BAM entry with PID=1234, timestamp=0x01d2f1e0a0b0c0d0
	data := make([]byte, 32)
	binary.LittleEndian.PutUint32(data[0:4], 1234)        // PID
	binary.LittleEndian.PutUint32(data[4:8], 0xa0b0c0d0)  // Timestamp Low
	binary.LittleEndian.PutUint32(data[8:12], 0x01d2f1e0) // Timestamp High

	entry := parseEntry(data, "valname1", "S-1-5-21-12345-67890-11111-1000")
	if entry.PID != 1234 {
		t.Errorf("PID = %d, want 1234", entry.PID)
	}
	if entry.Path != "valname1" {
		t.Errorf("Path = %s, want valname1", entry.Path)
	}
	if entry.OwnerSID != "S-1-5-21-12345-67890-11111-1000" {
		t.Errorf("OwnerSID = %s, want S-1-5-21-...", entry.OwnerSID)
	}
	want := winapi.FiletimeWordsToTime(0xa0b0c0d0, 0x01d2f1e0)
	if !entry.LastExecutionTime.Equal(want) {
		t.Errorf("LastExecutionTime = %v, want %v", entry.LastExecutionTime, want)
	}
}

func TestParseEntry_ShortData(t *testing.T) {
	// Data shorter than 32 bytes: Path and OwnerSID should still be set
	data := make([]byte, 16)
	entry := parseEntry(data, "partial_name", "S-1-0-0")
	if entry.PID != 0 {
		t.Errorf("PID = %d, want 0 for short data", entry.PID)
	}
	if entry.Path != "partial_name" {
		t.Errorf("Path = %q, want %q", entry.Path, "partial_name")
	}
	if entry.OwnerSID != "S-1-0-0" {
		t.Errorf("OwnerSID = %q, want %q", entry.OwnerSID, "S-1-0-0")
	}
}
