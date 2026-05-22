//go:build windows

package userassist

import "testing"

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
	for _, e := range entries {
		t.Logf("  %s (GUID=%s, runs=%d)", e.ProgramName, e.GUID, e.RunCount)
		if len(entries) > 10 {
			break
		}
	}
}
