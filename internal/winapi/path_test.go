//go:build windows

package winapi

import (
	"strings"
	"testing"
)

func TestExpandSystemRoot_NoPrefix(t *testing.T) {
	paths := []string{
		`C:\Windows\System32`,
		`D:\temp\file.txt`,
		`\\.\pipe\test`,
		`\\server\share`,
		``,
		`SystemRoot`,
	}
	for _, p := range paths {
		got := ExpandSystemRoot(p)
		if got != p {
			t.Errorf("ExpandSystemRoot(%q) = %q, want %q", p, got, p)
		}
	}
}

func TestExpandSystemRoot_Replaced(t *testing.T) {
	got := ExpandSystemRoot(`\SystemRoot\System32\drivers\etc\hosts`)
	if !strings.HasPrefix(got, `C:\`) && !strings.HasPrefix(got, `D:\`) {
		t.Errorf("ExpandSystemRoot result %q does not start with a drive letter", got)
	}
	if !strings.HasSuffix(got, `System32\drivers\etc\hosts`) {
		t.Errorf("ExpandSystemRoot result %q missing suffix", got)
	}
	if strings.Contains(got, `\SystemRoot`) {
		t.Errorf("ExpandSystemRoot result %q still contains \\SystemRoot", got)
	}
	t.Logf("ExpandSystemRoot = %s", got)
}

func TestExpandSystemRoot_MultiplePrefixes(t *testing.T) {
	// Multiple \SystemRoot occurrences — only the first should be replaced.
	got := ExpandSystemRoot(`\SystemRoot\foo\SystemRoot\bar`)
	count := strings.Count(got, `\SystemRoot`)
	if count != 1 {
		t.Errorf("expected 1 remaining \\SystemRoot, got %d in %q", count, got)
	}
}

func TestExpandSystemRoot_PlatformIndependent(t *testing.T) {
	// The result should be a valid absolute Windows path.
	got := ExpandSystemRoot(`\SystemRoot`)
	if len(got) < 3 || got[1] != ':' {
		t.Errorf("ExpandSystemRoot(%q) = %q, expected a drive-letter path", `\SystemRoot`, got)
	}
}
