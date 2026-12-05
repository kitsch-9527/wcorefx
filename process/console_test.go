//go:build windows

package process

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestIsConsoleLaunched(t *testing.T) {
	tests := []struct {
		name string
		task string
		want bool
	}{
		{"a process without a console", "console none", false},
		{"a console that the process has to itself", "console own", false},
		{"a console that the process shares with another process", "console shared", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := helperCommand(tt.task)
			if tt.task == "console shared" {
				// The helper attaches to the console of a peer that has one
				// of its own.
				peer := helperCommand("console hold")
				peerOut, err := peer.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := peer.Start(); err != nil {
					t.Fatalf("start the peer process: %v", err)
				}
				defer func() {
					peer.Process.Kill()
					peer.Wait()
				}()
				// The peer says when it has its console.
				ready := bufio.NewScanner(peerOut)
				for ready.Scan() && ready.Text() != "ready" {
				}
				cmd.Env = append(cmd.Env, helperPeer+"="+strconv.Itoa(peer.Process.Pid))
			}

			var out strings.Builder
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				// Windows does not give a process a console everywhere, a
				// service for example, which the helper reports.
				t.Skipf("the helper process could not get a console: %v\n%s", err, out.String())
			}
			launched, consoleErr := parseConsoleReport(out.String())
			if consoleErr != "" {
				t.Fatalf("IsConsoleLaunched() in the helper process failed: %s", consoleErr)
			}
			if launched != tt.want {
				t.Errorf("IsConsoleLaunched() = %v, want %v", launched, tt.want)
			}
		})
	}
}

// parseConsoleReport returns what a console task of the helper process
// prints: the result of IsConsoleLaunched and the message of its error, if
// it has one.
func parseConsoleReport(report string) (launched bool, consoleErr string) {
	for _, line := range strings.Split(report, "\n") {
		fmt.Sscanf(line, "launched %v", &launched)
		fmt.Sscanf(line, "error %q", &consoleErr)
	}
	return launched, consoleErr
}
