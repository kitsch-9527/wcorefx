//go:build windows

package file_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/kitsch-9527/wcorefx/file"
)

// driveLetter matches a path that starts with a drive letter.
var driveLetter = regexp.MustCompile(`^[A-Za-z]:\\`)

func TestNativePathToDOSPath(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		suffix string
	}{
		{
			name:   "SystemRoot",
			in:     `\SystemRoot\System32\ntdll.dll`,
			suffix: `\System32\ntdll.dll`,
		},
		{
			name:   "object manager path",
			in:     `\??\C:\Windows\notepad.exe`,
			suffix: `C:\Windows\notepad.exe`,
		},
		{
			name:   "drive letter",
			in:     `D:\tools\a.exe`,
			suffix: `D:\tools\a.exe`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, err := file.NativePathToDOSPath(tt.in)
			if err != nil {
				t.Fatalf("NativePathToDOSPath(%q): %v", tt.in, err)
			}
			if !driveLetter.MatchString(path) || !hasSuffix(path, tt.suffix) {
				t.Errorf("NativePathToDOSPath(%q) = %q, want a drive letter and the suffix %q", tt.in, path, tt.suffix)
			}
		})
	}
}

func TestNativePathToDOSPathUnknownDevice(t *testing.T) {
	if _, err := file.NativePathToDOSPath(`\Device\ThisDeviceDoesNotExist\x`); err == nil {
		t.Error("NativePathToDOSPath returned no error for a path on an unknown device")
	}
}

// hasSuffix reports whether s ends with suffix, ignoring the case, because
// the case of the Windows directory differs between installations.
func hasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}
