//go:build windows

package process

import (
	"os"
	"strings"
	"testing"
)

func TestEnvironment(t *testing.T) {
	env, err := Environment(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Environment() failed: %v", err)
	}
	if len(env) == 0 {
		t.Fatal("Environment() returned empty slice")
	}
	found := false
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			found = true
			break
		}
	}
	if !found {
		t.Error("Environment() did not contain PATH")
	}
}
