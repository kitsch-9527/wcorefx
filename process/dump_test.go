//go:build windows

package process

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestMiniDump(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "10", "127.0.0.1")
	err := cmd.Start()
	if err != nil {
		t.Fatalf("failed to start child process: %v", err)
	}
	pid := uint32(cmd.Process.Pid)
	defer cmd.Process.Kill()

	time.Sleep(500 * time.Millisecond)

	f, err := os.CreateTemp("", "wcorefx-test-*.dmp")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	dumpPath := f.Name()
	f.Close()
	defer os.Remove(dumpPath)

	err = MiniDump(pid, dumpPath, MiniDumpNormal)
	if err != nil {
		t.Skipf("MiniDump not permitted (may need admin): %v", err)
		return
	}
	t.Log("MiniDump succeeded")

	fi, err := os.Stat(dumpPath)
	if err != nil {
		t.Fatalf("failed to stat dump file: %v", err)
	}
	if fi.Size() == 0 {
		t.Fatal("dump file is empty")
	}
	t.Logf("dump file size: %d bytes", fi.Size())
}
