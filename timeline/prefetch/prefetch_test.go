//go:build windows

package prefetch

import (
	"os"
	"testing"
)

func TestParseDir(t *testing.T) {
	prefetchDir := os.Getenv("WINDIR") + `\Prefetch`
	entries, err := ParseDir(prefetchDir)
	if err != nil {
		t.Fatalf("ParseDir() error = %v", err)
	}
	t.Logf("Found %d prefetch entries", len(entries))
	for _, e := range entries {
		if e.Executable == "" {
			t.Error("Entry with empty Executable")
		}
	}
	for i, e := range entries {
		if i >= 10 {
			break
		}
		t.Logf("  %s (runs=%d)", e.Executable, e.RunCount)
	}
}

func TestParseFile_NonExistent(t *testing.T) {
	_, err := ParseFile(`C:\NONEXISTENT.pf`)
	if err == nil {
		t.Error("ParseFile() expected error for non-existent file")
	}
}
