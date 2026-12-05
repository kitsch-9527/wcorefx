//go:build windows

package process

import (
	"os"
	"testing"
)

func TestCwd(t *testing.T) {
	cwd, err := Cwd(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Cwd() failed: %v", err)
	}
	if cwd == "" {
		t.Fatal("Cwd() returned empty string")
	}
	t.Logf("Current process CWD: %s", cwd)
}
