//go:build windows

package process

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// entryWithID returns the entry of the list that has the process ID pid.
func entryWithID(entries []Entry, pid uint32) (Entry, bool) {
	for _, entry := range entries {
		if entry.PID == pid {
			return entry, true
		}
	}
	return Entry{}, false
}

func TestList(t *testing.T) {
	entries, err := List()
	if err != nil {
		t.Fatalf("List() failed: %v", err)
	}

	// The idle process and the System process exist on every Windows.
	for _, pid := range []uint32{0, 4} {
		if _, ok := entryWithID(entries, pid); !ok {
			t.Errorf("List() does not list the process with the ID %d", pid)
		}
	}

	entry, ok := entryWithID(entries, uint32(os.Getpid()))
	if !ok {
		t.Fatalf("List() does not list the test process, %d", os.Getpid())
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(entry.Name, filepath.Base(exe)) {
		t.Errorf("Name of the test process = %q, want %q", entry.Name, filepath.Base(exe))
	}
	if entry.ThreadCount == 0 {
		t.Error("ThreadCount of the test process = 0, want at least one thread")
	}
}

func TestFind(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(exe)

	tests := []struct {
		name     string
		query    string
		wantSelf bool
	}{
		{"the file name", name, true},
		{"the file name in another case", strings.ToUpper(name), true},
		{"the start of the file name", name[:4], true},
		{"a name that no process has", "wcorefx-no-such-process.exe", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found, err := Find(tt.query)
			if err != nil {
				t.Fatalf("Find(%q) failed: %v", tt.query, err)
			}
			for _, entry := range found {
				// The result holds what the query asked for.
				if !strings.Contains(strings.ToLower(entry.Name), strings.ToLower(tt.query)) {
					t.Errorf("Find(%q) listed %q", tt.query, entry.Name)
				}
			}
			if _, listed := entryWithID(found, uint32(os.Getpid())); listed != tt.wantSelf {
				t.Errorf("Find(%q) lists the test process = %v, want %v", tt.query, listed, tt.wantSelf)
			}
		})
	}
}

func TestFindByPath(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		path     string
		wantSelf bool
	}{
		{"the executable", exe, true},
		{"the executable in another case", strings.ToUpper(exe), true},
		{"the executable through a relative path", "relative", true},
		{"a file that no process runs", filepath.Join(os.TempDir(), "wcorefx-no-such-file.exe"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path
			if path == "relative" {
				path = relativePath(t, exe)
			}
			pids, err := FindByPath(path)
			if err != nil {
				t.Fatalf("FindByPath(%q) failed: %v", path, err)
			}
			var listed bool
			for _, pid := range pids {
				if pid == uint32(os.Getpid()) {
					listed = true
				}
			}
			if listed != tt.wantSelf {
				self, _ := Open(uint32(os.Getpid()))
				if self != nil {
					imagePath, _ := self.Path()
					self.Close()
					t.Logf("the test process has the image %q, and FindByPath compared with %q", imagePath, finalPath(path))
				}
				t.Errorf("FindByPath(%q) finds the test process = %v, want %v", path, listed, tt.wantSelf)
			}
			if !tt.wantSelf && len(pids) != 0 {
				t.Errorf("FindByPath(%q) returned %v, want no process", path, pids)
			}
		})
	}
}

// relativePath returns a path to file that starts with a dot. It skips the
// test where file lies on another drive, to which no relative path leads.
func relativePath(t *testing.T, file string) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Rel(wd, file)
	if err != nil {
		t.Skipf("no relative path leads from %s to %s: %v", wd, file, err)
	}
	return "." + string(filepath.Separator) + path
}
