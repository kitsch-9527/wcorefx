//go:build windows

package process

import (
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
)

func TestGetUserProcessParams64(t *testing.T) {
	h, err := windows.OpenProcess(
		windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ,
		false,
		windows.GetCurrentProcessId(),
	)
	if err != nil {
		t.Fatalf("OpenProcess failed: %v", err)
	}
	defer windows.CloseHandle(h)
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

// TestGetUserProcessParams64_AllProcessesCommandLine verifies that CommandLine
// does not panic for ANY visible process. This directly reproduces the crash
// condition: processes whose PEB is accessible but PROCESS_PARAMETERS memory
// reads return 0 bytes (empty slice, not nil).
func TestGetUserProcessParams64_AllProcessesCommandLine(t *testing.T) {
	procs, err := List()
	if err != nil {
		t.Fatalf("List() failed: %v", err)
	}
	for _, p := range procs {
		pid := p.ProcessID
		if pid == 0 || pid == 4 {
			continue // known to fail at OpenProcess, not interesting
		}
		t.Run(fmt.Sprintf("PID_%d", pid), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic for PID %d: %v", pid, r)
				}
			}()
			cmd, err := CommandLine(pid)
			if err != nil {
				t.Logf("CommandLine(%d): %v (expected for some processes)", pid, err)
			} else {
				t.Logf("CommandLine(%d): %q", pid, cmd)
			}
		})
	}
}

// TestConvertUTF16ToString 测试 UTF16 转 UTF8 转换函数。已在其他文件中存在，此处只做兼容性断言。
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
