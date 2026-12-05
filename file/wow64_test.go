//go:build windows

package file

import (
	"runtime"
	"strings"
	"testing"
)

func TestNormalizePath_NoSystem32(t *testing.T) {
	cases := []string{
		`C:\Windows`,
		`D:\temp\file.txt`,
		`C:\Windows\Sysnative\drivers\etc`,
		``,
	}
	for _, p := range cases {
		got := NormalizePath(p)
		if got != p {
			t.Errorf("NormalizePath(%q) = %q, want %q (unchanged)", p, got, p)
		}
	}
}

func TestNormalizePath_ReplacesSystem32OnWow64(t *testing.T) {
	input := `C:\Windows\System32\drivers\ntfs.sys`
	got := NormalizePath(input)
	t.Logf("NormalizePath(%q) = %q (GOARCH=%s)", input, got, runtime.GOARCH)

	if runtime.GOARCH == "386" {
		// On 386 build (WoW64 on 64-bit, or native on 32-bit), the
		// replacement should happen if IsWow64() is true.
		if strings.Contains(got, `\System32\`) {
			t.Errorf("On 386 build, expected \\System32\\ to be replaced; got %q", got)
		}
	}
}

func TestNormalizePath_Idempotent(t *testing.T) {
	input := `C:\Windows\System32\drivers\ntfs.sys`
	first := NormalizePath(input)
	second := NormalizePath(first)
	if first != second {
		t.Errorf("NormalizePath not idempotent: %q to %q", first, second)
	}
}
