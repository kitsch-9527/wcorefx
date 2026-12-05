//go:build windows

package process

import (
	"bufio"
	"errors"
	"os/exec"
	"sync"
	"testing"
	"time"
)

func TestProcessSuspendAndResume(t *testing.T) {
	skipBefore(t, 6, 0, "the calls that Suspend and Resume make")

	// The helper prints a line every 50 milliseconds: none while it is
	// suspended, and one as soon as it runs again.
	cmd := helperCommand("tick")
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the helper process: %v", err)
	}
	p, err := Open(uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("Open() of the helper process failed: %v", err)
	}

	type line struct {
		text string
		err  error
	}
	lines := make(chan line)
	done := make(chan struct{})
	var reading sync.WaitGroup
	reading.Add(1)
	go func() {
		defer reading.Done()
		reader := bufio.NewReader(output)
		for {
			text, err := reader.ReadString('\n')
			select {
			case lines <- line{text, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		// The end of the helper closes the pipe. Wait then needs the
		// reader to have left it, which it does on the end or on done.
		cmd.Process.Kill()
		close(done)
		reading.Wait()
		p.Close()
		cmd.Wait()
	}()

	if first := <-lines; first.err != nil {
		t.Fatalf("the helper process printed no line: %v", first.err)
	}

	if err := p.Suspend(); err != nil {
		t.Fatalf("Suspend() failed: %v", err)
	}
	// A line that the helper printed before the suspension took effect is
	// still on its way.
	suspended := false
	for inFlight := 0; !suspended; inFlight++ {
		select {
		case <-lines:
			if inFlight == 5 {
				t.Fatal("the helper process went on printing after Suspend")
			}
		case <-time.After(500 * time.Millisecond):
			// Nothing came in half a second, where a line came every 50
			// milliseconds.
			suspended = true
		}
	}

	if err := p.Resume(); err != nil {
		t.Fatalf("Resume() failed: %v", err)
	}
	select {
	case resumed := <-lines:
		if resumed.err != nil {
			t.Fatalf("the helper process printed no line after Resume: %v", resumed.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the helper process printed no line within five seconds after Resume")
	}
}

func TestProcessEnd(t *testing.T) {
	tests := []struct {
		name string
		end  func(*Process) error
		want int
	}{
		{"Terminate with the exit code 3", func(p *Process) error { return p.Terminate(3) }, 3},
		{"Kill", (*Process).Kill, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, helper := startHelper(t, "wait")

			if err := tt.end(helper); err != nil {
				t.Fatalf("ending the helper process failed: %v", err)
			}
			var exit *exec.ExitError
			if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != tt.want {
				t.Fatalf("the helper process ended with %v, want exit code %d", err, tt.want)
			}
			if exited, err := helper.Exited(); err != nil || !exited {
				t.Errorf("Exited() after the end = %v, %v; want true, <nil>", exited, err)
			}
		})
	}
}
