//go:build windows

package ps

import (
	"os"
	"testing"
)

func TestOpenFiles(t *testing.T) {
	files, err := OpenFiles(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("OpenFiles() failed: %v", err)
	}
	t.Logf("OpenFiles returned %d files", len(files))
}
