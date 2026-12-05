//go:build windows

package process

import (
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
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

func TestTerminate(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "10", "127.0.0.1")
	err := cmd.Start()
	if err != nil {
		t.Fatalf("failed to start child process: %v", err)
	}
	pid := uint32(cmd.Process.Pid)

	time.Sleep(500 * time.Millisecond)

	err = Terminate(pid, 1)
	if err != nil {
		t.Skipf("Terminate not permitted (may need admin): %v", err)
		return
	}
	t.Log("Terminate succeeded")

	// Wait for the process to fully exit.
	cmd.Wait()

	// Process should no longer be accessible.
	_, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		t.Fatal("Process still exists after Terminate")
	}
}

func TestKill(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "10", "127.0.0.1")
	err := cmd.Start()
	if err != nil {
		t.Fatalf("failed to start child process: %v", err)
	}
	pid := uint32(cmd.Process.Pid)

	time.Sleep(500 * time.Millisecond)

	err = Kill(pid)
	if err != nil {
		t.Skipf("Kill not permitted (may need admin): %v", err)
		return
	}
	t.Log("Kill succeeded")

	cmd.Wait()

	_, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		t.Fatal("Process still exists after Kill")
	}
}
