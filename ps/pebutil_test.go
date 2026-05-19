//go:build windows

package ps

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestGetUserProcessParams64(t *testing.T) {
	h := windows.CurrentProcess()
	params, err := getUserProcessParams64(h)
	if err != nil {
		t.Fatalf("getUserProcessParams64 failed: %v", err)
	}
	if params == nil {
		t.Fatal("getUserProcessParams64 returned nil")
	}
	if params.CommandLineAddress == 0 && params.CommandLineLength == 0 {
		t.Log("CommandLine is empty (may be expected)")
	}
	t.Logf("Got process params: CommandLineLength=%d, ImagePathNameLength=%d",
		params.CommandLineLength, params.ImagePathNameLength)
}

func TestConvertUTF16ToString(t *testing.T) {
	tests := []struct {
		name string
		src  []byte
		want string
	}{
		{
			name: "simple ascii",
			src:  []byte{'H', 0, 'e', 0, 'l', 0, 'l', 0, 'o', 0},
			want: "Hello",
		},
		{
			name: "empty",
			src:  nil,
			want: "",
		},
		{
			name: "empty bytes",
			src:  []byte{},
			want: "",
		},
		{
			name: "with null terminator",
			src:  []byte{'A', 0, 0, 0, 'B', 0},
			want: "A",
		},
		{
			name: "odd length truncated",
			src:  []byte{'A', 0, 'B', 0, 'C'},
			want: "AB",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := convertUTF16ToString(tt.src)
			if got != tt.want {
				t.Errorf("convertUTF16ToString = %q, want %q", got, tt.want)
			}
		})
	}
}
