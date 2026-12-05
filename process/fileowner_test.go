//go:build windows

package process

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsch-9527/wcorefx/internal/testutil"
	"golang.org/x/sys/windows"
)

// tempPath returns the path of a file that does not exist in the directory
// for temporary files.
func tempPath(t *testing.T) string {
	t.Helper()
	file, err := os.CreateTemp("", "wcorefx-process-test-*.tmp")
	if err != nil {
		t.Fatalf("create a temporary file: %v", err)
	}
	name := file.Name()
	file.Close()
	os.Remove(name)
	return name
}

// openFile creates the file at path and returns its handle, which the test
// closes, or the function that it tests. The test removes the file when it
// ends.
func openFile(t *testing.T, path string) windows.Handle {
	t.Helper()
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.CREATE_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	t.Cleanup(func() { os.Remove(path) })
	return handle
}

func TestFileOwners(t *testing.T) {
	skipBefore(t, 6, 0, "GetFinalPathNameByHandle")

	file := openTempFile(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	owners, err := FileOwners(file.Name())
	if err != nil {
		t.Fatalf("FileOwners() failed: %v", err)
	}
	var mine *FileOwner
	for i := range owners {
		if owners[i].PID == uint32(os.Getpid()) {
			mine = &owners[i]
		}
	}
	if mine == nil {
		t.Fatalf("FileOwners() does not list the test process among the %d owners of %s", len(owners), file.Name())
	}
	if mine.Handle != uint64(file.Fd()) {
		t.Errorf("Handle of the owner = %#x, want %#x, the handle of the file in the test process", mine.Handle, file.Fd())
	}
	// Windows reports the executable with the long name of every directory,
	// and the test may have got a short one.
	if !strings.EqualFold(mine.Name, filepath.Base(exe)) {
		t.Errorf("Name of the owner = %q, want %q", mine.Name, filepath.Base(exe))
	}
	if mine.Access == 0 {
		t.Error("Access of the handle grants no right")
	}
}

func TestFileOwnersWithoutOwner(t *testing.T) {
	skipBefore(t, 6, 0, "GetFinalPathNameByHandle")

	owners, err := FileOwners(tempPath(t))
	if err != nil {
		t.Fatalf("FileOwners() failed: %v", err)
	}
	if len(owners) != 0 {
		t.Errorf("FileOwners() of a file that does not exist returned %v, want no owner", owners)
	}
}

func TestProcessCloseHandle(t *testing.T) {
	p := self(t)
	path := tempPath(t)
	handle := openFile(t, path)

	if err := p.CloseHandle(uint64(handle)); err != nil {
		t.Fatalf("CloseHandle() failed: %v", err)
	}
	// The handle is gone: Windows does not know it any more.
	if kind, err := windows.GetFileType(handle); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Errorf("GetFileType() of the closed handle returned %d, %v; want an error that matches ERROR_INVALID_HANDLE", kind, err)
	}
}

func TestProcessCloseHandleOfSystemProcess(t *testing.T) {
	// The idle process and the System process have no handle that a test
	// could close: Windows stops working without them.
	system := &Process{pid: 4}
	if err := system.CloseHandle(0x10); !errors.Is(err, errProtectedProcess) {
		t.Errorf("CloseHandle() in the System process failed with %v, want an error that matches errProtectedProcess", err)
	}
}

func TestIsProtectedPID(t *testing.T) {
	tests := []struct {
		pid  uint32
		want bool
	}{
		{0, true}, {4, true}, {uint32(os.Getpid()), false},
	}
	for _, tt := range tests {
		if got := isProtectedPID(tt.pid); got != tt.want {
			t.Errorf("isProtectedPID(%d) = %v, want %v", tt.pid, got, tt.want)
		}
	}
}

// TestForceCloseFile closes handles in every process that holds the file,
// which only a test of a disposable machine should do.
func TestForceCloseFile(t *testing.T) {
	testutil.StateChanging(t)
	skipBefore(t, 6, 0, "GetFinalPathNameByHandle")

	path := tempPath(t)
	handle := openFile(t, path)

	closed, err := ForceCloseFile(path)
	if err != nil {
		t.Fatalf("ForceCloseFile() failed: %v", err)
	}
	if closed < 1 {
		t.Errorf("ForceCloseFile() closed %d handles, want at least the one of the test", closed)
	}
	if _, err := windows.GetFileType(handle); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Errorf("GetFileType() of the handle of the test returned %v, want an error that matches ERROR_INVALID_HANDLE", err)
	}
}

func TestStripPathPrefix(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{`C:\Windows\notepad.exe`, `C:\Windows\notepad.exe`},
		{`\\?\C:\Windows\notepad.exe`, `C:\Windows\notepad.exe`},
		{`\\?\UNC\server\share\file.txt`, `\\server\share\file.txt`},
		{`\\.\PhysicalDrive0`, `\\.\PhysicalDrive0`},
		{`\\?\`, `\\?\`},
	}
	for _, tt := range tests {
		if got := stripPathPrefix(tt.path); got != tt.want {
			t.Errorf("stripPathPrefix(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestFinalPath(t *testing.T) {
	skipBefore(t, 6, 0, "GetFinalPathNameByHandle")

	file := openTempFile(t)
	want := finalPath(file.Name())
	if !strings.EqualFold(filepath.Base(want), filepath.Base(file.Name())) {
		t.Errorf("finalPath(%q) = %q, want the name of the file at its end", file.Name(), want)
	}
	if !filepath.IsAbs(want) || strings.HasPrefix(want, `\\?\`) {
		t.Errorf("finalPath(%q) = %q, want a path with a drive letter", file.Name(), want)
	}
	// The path leads to the file through another case of its name.
	if got := finalPath(strings.ToUpper(file.Name())); got != want {
		t.Errorf("finalPath(%q) = %q, want %q", strings.ToUpper(file.Name()), got, want)
	}

	// A file that cannot be opened gives its path back, cleaned.
	missing := filepath.Join(os.TempDir(), "wcorefx-no-such-file.tmp")
	if got := finalPath(missing + string(filepath.Separator) + "."); got != missing {
		t.Errorf("finalPath() of a file that does not exist = %q, want %q", got, missing)
	}
}
