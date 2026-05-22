//go:build windows

package userassist

import (
	"encoding/binary"
	"testing"
)

func TestParseCurrentUser(t *testing.T) {
	entries, err := ParseCurrentUser()
	if err != nil {
		t.Fatalf("ParseCurrentUser() error = %v", err)
	}
	t.Logf("Found %d UserAssist entries", len(entries))
	for _, e := range entries {
		if e.ProgramName == "" {
			t.Error("Entry with empty ProgramName")
		}
	}
	for i, e := range entries {
		if i >= 10 {
			break
		}
		t.Logf("  %s (GUID=%s, runs=%d)", e.ProgramName, e.GUID, e.RunCount)
	}
}

func TestParseEntry_Valid(t *testing.T) {
	// Simulate a 24-byte UserAssist entry with RunCount=42, known FILETIME,
	// FocusCount=5, FocusTime=3000
	data := make([]byte, 24)
	binary.LittleEndian.PutUint32(data[0:4], 42)           // RunCount
	binary.LittleEndian.PutUint32(data[4:8], 0x12345678)   // LastRun Low
	binary.LittleEndian.PutUint32(data[8:12], 0x0ABCDEF0)  // LastRun High
	binary.LittleEndian.PutUint32(data[12:16], 5)           // FocusCount
	binary.LittleEndian.PutUint32(data[16:20], 3000)        // FocusTime

	entry := parseEntry(data, "HRZR_PGYFRFFVBA", "{GUID}")
	if entry.RunCount != 42 {
		t.Errorf("RunCount = %d, want 42", entry.RunCount)
	}
	if entry.LastRun.LowDateTime != 0x12345678 || entry.LastRun.HighDateTime != 0x0ABCDEF0 {
		t.Error("LastRun mismatch")
	}
	if entry.FocusCount != 5 {
		t.Errorf("FocusCount = %d, want 5", entry.FocusCount)
	}
	if entry.FocusTime != 3000 {
		t.Errorf("FocusTime = %d, want 3000", entry.FocusTime)
	}
	if entry.ProgramName != "UEME_CTLSESSION" {
		t.Errorf("ProgramName = %q, want %q", entry.ProgramName, "UEME_CTLSESSION")
	}
	if entry.RawName != "HRZR_PGYFRFFVBA" {
		t.Errorf("RawName = %q, want %q", entry.RawName, "HRZR_PGYFRFFVBA")
	}
	if entry.GUID != "{GUID}" {
		t.Errorf("GUID = %q, want %q", entry.GUID, "{GUID}")
	}
}

func TestParseEntry_ShortData(t *testing.T) {
	// Data shorter than 24 bytes: ProgramName and RawName should still be set
	data := make([]byte, 16)
	entry := parseEntry(data, "HRZR_PGYFRFFVBA", "{GUID}")
	if entry.ProgramName != "UEME_CTLSESSION" {
		t.Errorf("ProgramName = %q, want %q for short data", entry.ProgramName, "UEME_CTLSESSION")
	}
	if entry.RunCount != 0 {
		t.Errorf("RunCount = %d, want 0 for short data", entry.RunCount)
	}
}

func TestRot13(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"UEME_CTLSESSION", "HRZR_PGYFRFFVBA"},         // round-trip
		{"HRZR_PGYFRFFVBA", "UEME_CTLSESSION"},           // round-trip
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "NOPQRSTUVWXYZABCDEFGHIJKLM"},
		{"abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm"},
		{"123!@#", "123!@#"},                              // non-alpha unchanged
		{"", ""},                                          // empty string
	}
	for _, tt := range tests {
		got := rot13(tt.input)
		if got != tt.expected {
			t.Errorf("rot13(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestRot13_Identity(t *testing.T) {
	// rot13(rot13(s)) == s for all inputs
	inputs := []string{
		"UEME_CTLSESSION",
		"HRZR_PGYFRFFVBA",
		"Hello World",
		"123!@#abcXYZ",
		"",
	}
	for _, s := range inputs {
		if got := rot13(rot13(s)); got != s {
			t.Errorf("rot13(rot13(%q)) = %q, want %q", s, got, s)
		}
	}
}
