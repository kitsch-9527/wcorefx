//go:build windows

package process

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kitsch-9527/wcorefx/security"
	"github.com/kitsch-9527/wcorefx/sysinfo"
	"golang.org/x/sys/windows"
)

// self returns the test process. The test releases it when it ends.
func self(t *testing.T) *Process {
	t.Helper()
	p, err := Open(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// skipBefore skips t on a version of Windows that is older than the version
// that introduced what.
func skipBefore(t *testing.T, major, minor uint32, what string) {
	t.Helper()
	version, err := sysinfo.OSVersion()
	if err != nil {
		t.Fatalf("query the version of Windows: %v", err)
	}
	if !version.AtLeast(major, minor, 0) {
		t.Skipf("Windows %d.%d introduced %s; this is %s", major, minor, what, version)
	}
}

func TestOpen(t *testing.T) {
	t.Run("running process", func(t *testing.T) {
		p, err := Open(uint32(os.Getpid()))
		if err != nil {
			t.Fatalf("Open() failed: %v", err)
		}
		defer p.Close()
		if p.PID() != uint32(os.Getpid()) {
			t.Errorf("PID() = %d, want %d", p.PID(), os.Getpid())
		}
	})

	tests := []struct {
		name string
		pid  uint32
	}{
		{"the idle process, which has no object", 0},
		// Windows gives out IDs that are multiples of four.
		{"an ID outside the range of Windows", 0xffffffff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Open(tt.pid)
			if p != nil {
				p.Close()
				t.Errorf("Open(%d) returned a process", tt.pid)
			}
			if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("Open(%d) failed with %v, want an error that matches fs.ErrNotExist", tt.pid, err)
			}
			var notExist NotExistError
			if !errors.As(err, &notExist) || notExist.PID != tt.pid {
				t.Errorf("Open(%d) failed with %v, want a NotExistError for that ID", tt.pid, err)
			}
		})
	}
}

func TestProcessClose(t *testing.T) {
	p, err := Open(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("Close() failed: %v", err)
	}
	// Close of a process that it has released reports no error.
	if err := p.Close(); err != nil {
		t.Errorf("Close() after Close failed: %v", err)
	}
}

func TestProcessExited(t *testing.T) {
	if exited, err := self(t).Exited(); err != nil || exited {
		t.Errorf("Exited() of the test process = %v, %v; want false, <nil>", exited, err)
	}

	cmd := helperCommand("exit")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the helper process: %v", err)
	}
	p, err := Open(uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("Open() of the helper process failed: %v", err)
	}
	defer p.Close()

	// The helper ends while the test holds a handle to it.
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("the helper process ended with %v, want exit code 3", err)
	}
	if exited, err := p.Exited(); err != nil || !exited {
		t.Errorf("Exited() of an ended process = %v, %v; want true, <nil>", exited, err)
	}

	// The handle keeps the process for Windows, so that its ID still names
	// it.
	again, err := Open(p.PID())
	if err != nil {
		t.Errorf("Open() of an ended process whose handle is open failed: %v", err)
	}
	if again != nil {
		again.Close()
	}
}

func TestProcessParentIDAndSessionID(t *testing.T) {
	var out strings.Builder
	cmd := helperCommand("report")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("the helper process failed: %v\n%s", err, out.String())
	}

	var parent, session = ^uint64(0), ^uint64(0)
	for _, line := range strings.Split(out.String(), "\n") {
		fmt.Sscanf(line, "parent %d", &parent)
		fmt.Sscanf(line, "session %d", &session)
	}
	if uint32(parent) != uint32(os.Getpid()) {
		t.Errorf("ParentID() in the helper process = %d, want %d, the test process", parent, os.Getpid())
	}
	// The helper inherits the session of the test process.
	want, err := self(t).SessionID()
	if err != nil {
		t.Fatalf("SessionID() failed: %v", err)
	}
	if uint32(session) != want {
		t.Errorf("SessionID() in the helper process = %d, want %d", session, want)
	}
}

func TestProcessTimes(t *testing.T) {
	before := time.Now()
	_, helper := startHelper(t, "wait")
	after := time.Now()

	times, err := helper.Times()
	if err != nil {
		t.Fatalf("Times() failed: %v", err)
	}
	if times.Creation.Before(before) || times.Creation.After(after) {
		t.Errorf("Creation = %v, want a time between %v and %v", times.Creation, before, after)
	}
	if !times.Exit.IsZero() {
		t.Errorf("Exit of a running process = %v, want the zero time", times.Exit)
	}
	if times.Kernel < 0 || times.User < 0 {
		t.Errorf("Kernel and User = %v and %v, want no negative time", times.Kernel, times.User)
	}
}

func TestProcessPath(t *testing.T) {
	path, err := self(t).Path()
	if err != nil {
		t.Fatalf("Path() failed: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(path) {
		t.Errorf("Path() = %q, want an absolute path", path)
	}
	if !strings.EqualFold(filepath.Base(path), filepath.Base(exe)) {
		t.Errorf("Path() = %q, want the executable %q", path, exe)
	}
}

func TestProcessUser(t *testing.T) {
	// The token of the test process needs no handle to close.
	want, err := security.TokenUser(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatal(err)
	}
	got, err := self(t).User()
	if err != nil {
		t.Fatalf("User() failed: %v", err)
	}
	if got != want {
		t.Errorf("User() = %v, want %v", got, want)
	}
}

func TestProcessIs64Bit(t *testing.T) {
	// A 32-bit program is a 32-bit process on every version of Windows,
	// and a 64-bit program is a 64-bit process.
	want := strconv.IntSize == 64
	if got, err := self(t).Is64Bit(); err != nil || got != want {
		t.Errorf("Is64Bit() = %v, %v; want %v, <nil>", got, err, want)
	}
}

func TestProcessProtection(t *testing.T) {
	skipBefore(t, 6, 3, "the query of the protection of a process")

	protection, err := self(t).Protection()
	if err != nil {
		t.Fatalf("Protection() failed: %v", err)
	}
	if protection != (Protection{}) {
		t.Errorf("Protection() = %v, want a process without protection", protection)
	}
}

func TestProcessPriorityClass(t *testing.T) {
	tests := []struct {
		name    string
		created uint32
		want    PriorityClass
	}{
		// The class is named outright: a child that starts without one
		// takes the class of the test process where that is idle or below
		// normal, which a build machine can be.
		{"a process that starts in the normal class", windows.NORMAL_PRIORITY_CLASS, PriorityNormal},
		{"a process that starts in the idle class", windows.IDLE_PRIORITY_CLASS, PriorityIdle},
		{"a process that starts below normal", windows.BELOW_NORMAL_PRIORITY_CLASS, PriorityBelowNormal},
		{"a process that starts above normal", windows.ABOVE_NORMAL_PRIORITY_CLASS, PriorityAboveNormal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := helperCommand("wait")
			cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: tt.created}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start the helper process: %v", err)
			}
			defer func() {
				cmd.Process.Kill()
				cmd.Wait()
			}()
			p, err := Open(uint32(cmd.Process.Pid))
			if err != nil {
				t.Fatalf("Open() of the helper process failed: %v", err)
			}
			defer p.Close()

			got, err := p.PriorityClass()
			if err != nil {
				t.Fatalf("PriorityClass() of the helper process, which started with the flags %#x, failed: %v", tt.created, err)
			}
			if got != tt.want {
				t.Errorf("PriorityClass() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestProcessCommandLine(t *testing.T) {
	commandLine, err := self(t).CommandLine()
	if err != nil {
		t.Fatalf("CommandLine() failed: %v", err)
	}
	if commandLine == "" {
		t.Fatal("CommandLine() is empty")
	}
	// The line quotes an argument that has a space in it.
	for _, arg := range os.Args {
		if !strings.Contains(commandLine, arg) && !strings.Contains(commandLine, `"`+arg+`"`) {
			t.Errorf("CommandLine() = %q, want the argument %q in it", commandLine, arg)
		}
	}
}

func TestProcessWorkingDirectory(t *testing.T) {
	want, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	got, err := self(t).WorkingDirectory()
	if err != nil {
		t.Fatalf("WorkingDirectory() failed: %v", err)
	}
	// The process parameters keep the directory with the separator that ends
	// it, and Go takes the separator away.
	trim := func(s string) string {
		return strings.TrimRight(strings.TrimRight(s, `\`), "/")
	}
	if !strings.EqualFold(trim(got), trim(want)) {
		t.Errorf("WorkingDirectory() = %q, want %q", got, want)
	}
}

func TestProcessEnvironment(t *testing.T) {
	variables, err := self(t).Environment()
	if err != nil {
		t.Fatalf("Environment() failed: %v", err)
	}
	if len(variables) == 0 {
		t.Fatal("Environment() returned no variable")
	}

	have := make(map[string]bool, len(variables))
	for _, variable := range variables {
		if !strings.Contains(variable, "=") {
			t.Errorf("Environment() has %q, which is not in the form NAME=value", variable)
		}
		have[variable] = true
	}
	for _, variable := range os.Environ() {
		if !have[variable] {
			t.Errorf("Environment() lacks %q", variable)
		}
	}
}

func TestProcessModules(t *testing.T) {
	modules, err := self(t).Modules()
	if err != nil {
		t.Fatalf("Modules() failed: %v", err)
	}
	if len(modules) == 0 {
		t.Fatal("Modules() returned no module")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Windows loads the executable before every other module.
	if !strings.EqualFold(filepath.Base(modules[0].Path), filepath.Base(exe)) {
		t.Errorf("the first module is %q, want the executable %q", modules[0].Path, exe)
	}

	names := make(map[string]bool, len(modules))
	for _, module := range modules {
		if module.Base == 0 {
			t.Errorf("the module %q has the base address 0", module.Path)
		}
		if module.Name != filepath.Base(module.Path) {
			t.Errorf("the module %q has the name %q", module.Path, module.Name)
		}
		names[strings.ToLower(module.Name)] = true
	}
	// No program of Go runs without these two.
	for _, want := range []string{"kernel32.dll", "ntdll.dll"} {
		if !names[want] {
			t.Errorf("Modules() does not list %s", want)
		}
	}
}

func TestProcessThreads(t *testing.T) {
	threads, err := self(t).Threads()
	if err != nil {
		t.Fatalf("Threads() failed: %v", err)
	}
	if len(threads) == 0 {
		t.Fatal("Threads() returned no thread")
	}

	current := windows.GetCurrentThreadId()
	found := false
	for _, thread := range threads {
		if thread.ID == 0 {
			t.Error("Threads() lists a thread with the ID 0")
		}
		if thread.ID == current {
			found = true
		}
	}
	if !found {
		t.Errorf("Threads() does not list the thread that runs the test, %d", current)
	}
}

func TestProcessCounters(t *testing.T) {
	p := self(t)

	memory, err := p.MemoryUsage()
	if err != nil {
		t.Fatalf("MemoryUsage() failed: %v", err)
	}
	if memory.WorkingSet == 0 {
		t.Errorf("WorkingSet = %d, want memory of a running process", memory.WorkingSet)
	}
	if _, err := p.IOCounters(); err != nil {
		t.Errorf("IOCounters() failed: %v", err)
	}

	// Every file that the test opens takes a handle.
	const files = 16
	before, err := p.HandleCount()
	if err != nil {
		t.Fatalf("HandleCount() failed: %v", err)
	}
	// The files stay open until the second count.
	opened := make([]*os.File, 0, files)
	for i := 0; i < files; i++ {
		opened = append(opened, openTempFile(t))
	}
	after, err := p.HandleCount()
	if err != nil {
		t.Fatalf("HandleCount() failed: %v", err)
	}
	for _, file := range opened {
		file.Close()
	}
	if after-before < files {
		t.Errorf("HandleCount() rose by %d for %d open files, want at least %d", after-before, files, files)
	}
}
