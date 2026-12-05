//go:build windows

package process

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// helperTask and helperPeer name the task of the test binary when it runs as
// the child of a test. See TestHelperProcess.
const (
	helperTask = "WCOREFX_TEST_HELPER"
	helperPeer = "WCOREFX_TEST_HELPER_PEER"
)

// helperCommand returns a command that runs the test binary as a child which
// does what task says. See TestHelperProcess.
func helperCommand(task string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), helperTask+"="+task)
	return cmd
}

// startHelper starts a child that does what task says, waits until it has
// started, and returns it with its Process. The child gets the environment
// variables env in addition to those of the test. The test ends the child
// when it ends.
func startHelper(t *testing.T, task string, env ...string) (*exec.Cmd, *Process) {
	t.Helper()
	cmd := helperCommand(task)
	cmd.Env = append(cmd.Env, env...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the helper process: %v", err)
	}
	p, err := Open(uint32(cmd.Process.Pid))
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("open the helper process: %v", err)
	}
	t.Cleanup(func() {
		p.Close()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return cmd, p
}

// openTempFile creates a file in the directory for temporary files, keeps it
// open, and removes it when the test ends. A test that ends the handle
// behind the file keeps the file reachable until it has, or the runtime
// closes the handle when it collects the file.
func openTempFile(t *testing.T) *os.File {
	t.Helper()
	file, err := os.CreateTemp("", "wcorefx-process-test-*.tmp")
	if err != nil {
		t.Fatalf("create a temporary file: %v", err)
	}
	t.Cleanup(func() {
		file.Close()
		os.Remove(file.Name())
	})
	return file
}

// TestHelperProcess is not a test. It does what the environment says when
// the test binary runs as the child of a test, and it does nothing when the
// test binary runs as a test.
func TestHelperProcess(t *testing.T) {
	task := os.Getenv(helperTask)
	if task == "" {
		t.Skip("runs only as the child of a test")
	}
	switch task {
	case "exit":
		os.Exit(3)
	case "wait":
		// A test ends the process.
		time.Sleep(time.Minute)
		os.Exit(0)
	case "tick":
		// A test reads the lines until it stops the process.
		for {
			fmt.Println(time.Now().UnixNano())
			time.Sleep(50 * time.Millisecond)
		}
	case "report":
		p, err := Open(uint32(os.Getpid()))
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		parent, err := p.ParentID()
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		session, err := p.SessionID()
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		fmt.Printf("parent %d\nsession %d\n", parent, session)
		os.Exit(0)
	case "console own", "console shared", "console none", "console hold":
		kernel32 := windows.NewLazySystemDLL("kernel32.dll")
		freeConsole := kernel32.NewProc("FreeConsole")
		allocConsole := kernel32.NewProc("AllocConsole")
		// A process that has a console keeps it: AllocConsole and
		// AttachConsole would fail.
		freeConsole.Call()
		switch task {
		case "console own", "console hold":
			// A console that no other process is attached to.
			if r, _, err := allocConsole.Call(); r == 0 {
				fmt.Printf("error %q\n", "allocate a console: "+err.Error())
				os.Exit(1)
			}
		case "console shared":
			peer, err := strconv.ParseUint(os.Getenv(helperPeer), 10, 32)
			if err != nil {
				fmt.Printf("error %q\n", "the ID of the peer process: "+err.Error())
				os.Exit(1)
			}
			attachConsole := kernel32.NewProc("AttachConsole")
			if r, _, err := attachConsole.Call(uintptr(peer)); r == 0 {
				fmt.Printf("error %q\n", "attach to the console of the peer: "+err.Error())
				os.Exit(1)
			}
		}
		if task == "console hold" {
			// The test reads the line and attaches another process.
			fmt.Println("ready")
			time.Sleep(time.Minute)
			os.Exit(0)
		}
		launched, err := IsConsoleLaunched()
		fmt.Printf("launched %v\nerror %q\n", launched, err)
		os.Exit(0)
	default:
		fmt.Println("error: unknown task", task)
		os.Exit(1)
	}
}
