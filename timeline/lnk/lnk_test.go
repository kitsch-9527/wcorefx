//go:build windows

package lnk

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDirRecent(t *testing.T) {
	recentDir := filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Recent`)
	entries, err := ParseDir(recentDir)
	if err != nil {
		t.Fatalf("ParseDir() error = %v", err)
	}
	t.Logf("Found %d LNK files", len(entries))
	for _, e := range entries {
		t.Logf("  Target: %s", e.TargetPath)
		if len(entries) > 10 {
			break
		}
	}
}

func TestParse_NonExistent(t *testing.T) {
	_, err := Parse(`C:\NONEXISTENT_LNK_12345.lnk`)
	if err == nil {
		t.Error("Parse() expected error for non-existent file")
	}
}
