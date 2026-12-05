//go:build windows

package process

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFindFileOwners_basic(t *testing.T) {
	f, err := os.CreateTemp("", "wcorefx-test-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.Close()
		os.Remove(f.Name())
	})

	// Write something so it's definitely a disk-backed file.
	_, err = f.Write([]byte("test data"))
	if err != nil {
		t.Fatal(err)
	}

	owners, err := FindFileOwners(f.Name())
	if err != nil {
		t.Fatalf("FindFileOwners(%q) failed: %v", f.Name(), err)
	}

	// Our own PID should be in the owners list.
	ourPID := uint32(os.Getpid())
	found := false
	for _, o := range owners {
		t.Logf("owner: PID=%d ProcessName=%s HandleValue=%d GrantAccess=%d",
			o.PID, o.ProcessName, o.HandleValue, o.GrantAccess)

		if o.PID == ourPID {
			found = true
		}
	}
	if !found {
		t.Errorf("expected our PID %d to appear in FileOwnerEntry results, got %d entries",
			ourPID, len(owners))
	}
}

func TestCloseHandle_duplicated(t *testing.T) {
	f, err := os.CreateTemp("", "wcorefx-close-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.Close()
		os.Remove(f.Name())
	})
	_, err = f.Write([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate the handle so we can safely close one copy.
	rawHandle := windows.Handle(f.Fd())
	var dupHandle windows.Handle
	err = windows.DuplicateHandle(
		windows.CurrentProcess(), rawHandle,
		windows.CurrentProcess(), &dupHandle,
		0, false, windows.DUPLICATE_SAME_ACCESS,
	)
	if err != nil {
		t.Fatal(err)
	}
	dupClosed := false
	t.Cleanup(func() {
		if !dupClosed {
			windows.CloseHandle(dupHandle)
		}
	})

	// FindFileOwners should discover the duplicated handle.
	ourPID := uint32(os.Getpid())
	owners, err := FindFileOwners(f.Name())
	if err != nil {
		t.Fatal(err)
	}

	var targetEntry *FileOwnerEntry
	for _, o := range owners {
		t.Logf("owner: PID=%d HandleValue=%d", o.PID, o.HandleValue)
		if o.PID == ourPID && o.HandleValue == uint64(dupHandle) {
			targetEntry = &o
			break
		}
	}
	if targetEntry == nil {
		t.Fatalf("expected to find duplicated handle %d in owners list", dupHandle)
	}

	// Close the duplicated handle via CloseHandle.
	err = CloseHandle(targetEntry.PID, targetEntry.HandleValue)
	if err != nil {
		t.Fatalf("CloseHandle(PID=%d, Handle=%d) failed: %v",
			targetEntry.PID, targetEntry.HandleValue, err)
	}
	dupClosed = true

	// Verify the original handle is still usable.
	var buf [4]byte
	_, err = f.ReadAt(buf[:], 0)
	if err != nil {
		t.Fatalf("original file handle became invalid after CloseHandle: %v", err)
	}

	// Verify the closed handle is no longer in the owners list.
	owners2, err := FindFileOwners(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range owners2 {
		if o.PID == ourPID && o.HandleValue == uint64(dupHandle) {
			t.Errorf("handle %d was still found after CloseHandle", dupHandle)
		}
	}
}

func TestForceCloseFile_duplicated(t *testing.T) {
	f, err := os.CreateTemp("", "wcorefx-forceclose-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	filePath := f.Name()
	t.Cleanup(func() {
		// f.Close() will error since ForceCloseFile closes the underlying handle;
		// that is expected. Remove the file regardless.
		f.Close()
		os.Remove(filePath)
	})
	_, err = f.Write([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate to have an extra handle we can verify was also closed.
	rawHandle := windows.Handle(f.Fd())
	var dupHandle windows.Handle
	err = windows.DuplicateHandle(
		windows.CurrentProcess(), rawHandle,
		windows.CurrentProcess(), &dupHandle,
		0, false, windows.DUPLICATE_SAME_ACCESS,
	)
	if err != nil {
		t.Fatal(err)
	}
	dupClosed := false
	t.Cleanup(func() {
		if !dupClosed {
			windows.CloseHandle(dupHandle)
		}
	})

	// Count handles held by our PID before ForceCloseFile.
	ownersBefore, err := FindFileOwners(filePath)
	if err != nil {
		t.Fatal(err)
	}
	ourPID := uint32(os.Getpid())
	countBefore := 0
	for _, o := range ownersBefore {
		if o.PID == ourPID {
			countBefore++
		}
	}

	// ForceCloseFile closes ALL handles — including the one backing f.
	// The warning in the docstring explicitly states this is expected.
	closed, err := ForceCloseFile(filePath)
	if err != nil {
		t.Fatalf("ForceCloseFile(%q) failed: %v", filePath, err)
	}
	t.Logf("ForceCloseFile closed %d handles (before: %d handles from our PID)", closed, countBefore)
	if closed == 0 {
		t.Errorf("expected at least 1 handle to be closed")
	}
	dupClosed = true

	// The os.File handle is now invalid (closed by ForceCloseFile).
	// Verify the file is still on disk by re-opening it.
	f2, err := os.Open(filePath)
	if err != nil {
		t.Fatalf("cannot re-open file after ForceCloseFile: %v", err)
	}
	defer f2.Close()
	var buf [4]byte
	_, err = f2.ReadAt(buf[:], 0)
	if err != nil {
		t.Fatalf("cannot read re-opened file after ForceCloseFile: %v", err)
	}
	if string(buf[:]) != "test" {
		t.Errorf("unexpected content after ForceCloseFile: got %q, want %q", string(buf[:]), "test")
	}
}
