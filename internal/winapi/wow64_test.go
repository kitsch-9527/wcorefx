//go:build windows

package winapi

import (
	"runtime"
	"strings"
	"testing"
)

func TestProcIsWow64Process_Loads(t *testing.T) {
	// Verify the Proc loads without error.
	// IsWow64Process is available on all 64-bit Windows (XP SP2+).
	// On 32-bit Windows the DLL entry point doesn't exist — load() will error,
	// which is also acceptable behavior.
	p := ProcIsWow64Process
	_, err := p.CallRet()
	if err != nil {
		t.Logf("IsWow64Process not available on this system (expected on 32-bit): %v", err)
	}
}

func TestIsWow64_Runs(t *testing.T) {
	// IsWow64 should never panic or return an error; it should always return a bool.
	got := IsWow64()
	t.Logf("IsWow64() = %v (GOARCH=%s)", got, runtime.GOARCH)
	// No assertion on true/false — on 64-bit Win11 running 32-bit it should be true;
	// on 32-bit XP it should be false. Both are valid.
}

func TestNormalizeSystemPath_NoSystem32(t *testing.T) {
	cases := []string{
		`C:\Windows`,
		`D:\temp\file.txt`,
		`\\.\pipe\test`,
		`\\server\share\path`,
		``,
		`C:\Windows\Sysnative\drivers\etc`,
		`C:\Windows\system32`, // no trailing backslash — no \System32\ pattern
	}
	for _, p := range cases {
		got := NormalizeSystemPath(p)
		if got != p {
			t.Errorf("NormalizeSystemPath(%q) = %q, want %q", p, got, p)
		}
	}
}

func TestNormalizeSystemPath_ReplaceSystem32(t *testing.T) {
	if !IsWow64() {
		t.Skip("a 32-bit process on 64-bit Windows is the only one whose System32 Windows redirects")
	}
	cases := []struct {
		input string
		want  string
	}{
		{`C:\Windows\System32\drivers\ntfs.sys`, `C:\Windows\Sysnative\drivers\ntfs.sys`},
		{`\System32\config\SAM`, `\Sysnative\config\SAM`},
		{`C:\Windows\System32\`, `C:\Windows\Sysnative\`},
		{`System32\file.dll`, `System32\file.dll`}, // no leading backslash
	}
	for _, c := range cases {
		got := NormalizeSystemPath(c.input)
		if got != c.want {
			t.Errorf("NormalizeSystemPath(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

func TestNormalizeSystemPath_CaseInsensitive(t *testing.T) {
	if !IsWow64() {
		t.Skip("a 32-bit process on 64-bit Windows is the only one whose System32 Windows redirects")
	}
	cases := []struct {
		input string
		want  string
	}{
		{`C:\Windows\SYSTEM32\drivers\ntfs.sys`, `C:\Windows\Sysnative\drivers\ntfs.sys`},
		{`C:\Windows\system32\drivers\ntfs.sys`, `C:\Windows\Sysnative\drivers\ntfs.sys`},
		{`C:\Windows\System32\drivers\ntfs.sys`, `C:\Windows\Sysnative\drivers\ntfs.sys`},
	}
	for _, c := range cases {
		got := NormalizeSystemPath(c.input)
		if got != c.want {
			t.Errorf("NormalizeSystemPath(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

func TestNormalizeSystemPath_NoPartialMatch(t *testing.T) {
	// Paths containing System32 as part of a longer component should NOT match.
	cases := []string{
		`C:\Windows\System32XX\file.dll`,
		`C:\Windows\System32xxx\`,
		`C:\PreSystem32\file.dll`,
	}
	for _, p := range cases {
		got := NormalizeSystemPath(p)
		if got != p {
			t.Errorf("NormalizeSystemPath(%q) altered path to %q — should not match partial", p, got)
		}
	}
}

func TestNormalizeSystemPath_MultipleOccurrences(t *testing.T) {
	if !IsWow64() {
		t.Skip("a 32-bit process on 64-bit Windows is the only one whose System32 Windows redirects")
	}
	// If there are multiple \System32\ instances, all should be replaced.
	input := `\System32\foo\System32\bar`
	got := NormalizeSystemPath(input)
	if strings.Contains(got, `\System32`) {
		t.Errorf("NormalizeSystemPath(%q) = %q, still contains \\System32", input, got)
	}
	if !strings.Contains(got, `\Sysnative`) {
		t.Errorf("NormalizeSystemPath(%q) = %q, expected \\Sysnative", input, got)
	}
}

func TestNormalizeSystemPath_Normalized(t *testing.T) {
	t.Logf("IsWow64() = %v on this system", IsWow64())
}
