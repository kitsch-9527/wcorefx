//go:build windows

package process

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProcessDump(t *testing.T) {
	tests := []struct {
		name  string
		flags DumpFlag
	}{
		{"what a debugger needs", DumpNormal},
		{"what a debugger needs, the handles and the unloaded modules", DumpWithHandleData | DumpWithUnloadedModules},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, helper := startHelper(t, "wait")
			path := filepath.Join(t.TempDir(), "helper.dmp")

			if err := helper.Dump(path, tt.flags); err != nil {
				t.Fatalf("Dump() failed: %v", err)
			}
			dump, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// The header of a minidump starts with its signature MDMP and
			// is 32 bytes long.
			if len(dump) < 32 {
				t.Fatalf("%s has %d bytes, want a minidump", path, len(dump))
			}
			if string(dump[:4]) != "MDMP" {
				t.Errorf("%s starts with %q, want the signature of a minidump", path, dump[:4])
			}
		})
	}
}

func TestProcessDumpToDirectoryWithout(t *testing.T) {
	_, helper := startHelper(t, "wait")
	path := filepath.Join(t.TempDir(), "missing", "helper.dmp")

	if err := helper.Dump(path, DumpNormal); err == nil {
		t.Errorf("Dump() to %s succeeded, want an error for a directory that does not exist", path)
	}
}
