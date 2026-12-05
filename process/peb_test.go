//go:build windows

package process

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// utf16le returns the UTF-16 encoding of s, as the memory of a process
// holds it on a machine of the little-endian order.
func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	data := make([]byte, 2*len(units))
	for i, unit := range units {
		binary.LittleEndian.PutUint16(data[2*i:], unit)
	}
	return data
}

func TestDecodeUTF16(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, ""},
		{"ASCII", utf16le("Hello"), "Hello"},
		{"a character outside ASCII", utf16le("\u00e4\u4e2d\U0001f600"), "\u00e4\u4e2d\U0001f600"},
		{"a null character ends the string", utf16le("AB\x00CD"), "AB"},
		{"an odd number of bytes", utf16le("ABC")[:5], "AB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decodeUTF16(tt.data); got != tt.want {
				t.Errorf("decodeUTF16(% x) = %q, want %q", tt.data, got, tt.want)
			}
		})
	}
}

func TestParseEnvironmentBlock(t *testing.T) {
	tests := []struct {
		name  string
		block string
		want  []string
	}{
		{"empty", "", nil},
		{"the end alone", "\x00", nil},
		{"one variable", "A=1\x00", []string{"A=1"}},
		{
			"three variables",
			"A=1\x00NAME=\u00e4\u00f6\u00fc\x00PATH=C:\\Windows\x00",
			[]string{"A=1", "NAME=\u00e4\u00f6\u00fc", "PATH=C:\\Windows"},
		},
		{"no end", "A=1\x00B", []string{"A=1", "B"}},
		{"an empty value", "A=\x00", []string{"A="}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseEnvironmentBlock(utf16le(tt.block))
			if len(got) != len(tt.want) {
				t.Fatalf("parseEnvironmentBlock(%q) = %q, want %q", tt.block, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("parseEnvironmentBlock(%q)[%d] = %q, want %q", tt.block, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestEnvironmentEnd(t *testing.T) {
	// The result counts the bytes up to and including the null character
	// that ends the last variable.
	tests := []struct {
		name  string
		block string
		want  int
	}{
		{"empty", "", -1},
		{"one null character", "\x00", -1},
		{"the end of an empty block alone", "\x00\x00", 2},
		{"a variable and the end", "A=1\x00\x00", 8},
		{"a variable without the end", "A=1", -1},
		{"an end that lacks a character", "A=1\x00", -1},
		{"two variables and the end", "A=1\x00B=2\x00\x00", 16},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The last byte of the block is missing, as a short read
			// leaves it.
			block := utf16le(tt.block)
			if tt.name == "an end that lacks a character" {
				block = block[:len(block)-1]
			}
			if got := environmentEnd(block); got != tt.want {
				t.Errorf("environmentEnd(%q) = %d, want %d", tt.block, got, tt.want)
			}
		})
	}
}

func TestEnvironmentOfHelperProcess(t *testing.T) {
	// The variable exists in the helper process alone.
	const variable = "WCOREFX_ONLY_IN_THE_HELPER"
	_, helper := startHelper(t, "wait", variable+"=1")

	variables, err := helper.Environment()
	if err != nil {
		// Windows can place the environment block of a process in memory
		// that another process cannot read, which no code of this package
		// changes. TestProcessEnvironment covers the parsing.
		if errors.Is(err, windows.STATUS_PARTIAL_COPY) || errors.Is(err, windows.STATUS_ACCESS_DENIED) ||
			errors.Is(err, windows.ERROR_PARTIAL_COPY) {
			t.Skipf("the environment block of the helper process is not readable: %v", err)
		}
		t.Fatalf("Environment() of the helper process failed: %v", err)
	}
	for _, v := range variables {
		if strings.HasPrefix(v, variable+"=") {
			if v != variable+"=1" {
				t.Errorf("Environment() of the helper process has %q, want %q", v, variable+"=1")
			}
			return
		}
	}
	t.Errorf("Environment() of the helper process lacks %s", variable)
}
