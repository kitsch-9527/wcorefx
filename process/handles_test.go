//go:build windows

package process

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestProcessHandles(t *testing.T) {
	p := self(t)
	file := openTempFile(t)

	handles, err := p.Handles()
	if err != nil {
		t.Fatalf("Handles() failed: %v", err)
	}

	byValue := make(map[uint64]Handle, len(handles))
	for _, handle := range handles {
		if handle.Value == 0 {
			t.Error("Handles() lists a handle with the value 0")
		}
		byValue[handle.Value] = handle
	}

	tests := []struct {
		name  string
		value uint64
		want  string
	}{
		{"the handle of the test process", uint64(p.handle), "Process"},
		{"a handle of a file", uint64(file.Fd()), "File"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handle, ok := byValue[tt.value]
			if !ok {
				t.Fatalf("Handles() does not list the handle %#x", tt.value)
			}
			if handle.Type != tt.want {
				t.Errorf("the handle %#x has the type %q, want %q", tt.value, handle.Type, tt.want)
			}
			if handle.Access == 0 {
				t.Errorf("the handle %#x grants no access right", tt.value)
			}
		})
	}
}

func TestProcessOpenFiles(t *testing.T) {
	skipBefore(t, 6, 0, "GetFinalPathNameByHandle")

	p := self(t)
	file := openTempFile(t)

	files, err := p.OpenFiles()
	if err != nil {
		t.Fatalf("OpenFiles() failed: %v", err)
	}
	for _, open := range files {
		if open.Handle == uint64(file.Fd()) {
			// Windows reports the path with the long name of every
			// directory, and the test may have got a short one.
			if !strings.EqualFold(filepath.Base(open.Path), filepath.Base(file.Name())) {
				t.Errorf("OpenFiles() names the handle %#x %q, want the file %q", open.Handle, open.Path, file.Name())
			}
			return
		}
	}
	t.Errorf("OpenFiles() does not list the open file %s, which the test holds under the handle %#x", file.Name(), file.Fd())
}
