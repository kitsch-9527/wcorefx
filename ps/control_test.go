//go:build windows

package ps

import (
	"os/exec"
	"testing"
	"time"
)

func TestSuspendResume(t *testing.T) {
	// Start a child process to test suspend/resume.
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "10", "127.0.0.1")
	err := cmd.Start()
	if err != nil {
		t.Fatalf("failed to start child process: %v", err)
	}
	pid := uint32(cmd.Process.Pid)
	defer cmd.Process.Kill()

	time.Sleep(500 * time.Millisecond)

	err = Suspend(pid)
	if err != nil {
		t.Skipf("Suspend not permitted (may need admin): %v", err)
		return
	}
	t.Log("Suspend succeeded")

	err = Resume(pid)
	if err != nil {
		t.Fatalf("Resume() failed after successful Suspend: %v", err)
	}
	t.Log("Resume succeeded")
}
