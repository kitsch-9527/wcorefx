// Command processes lists the running processes with their parent, session
// and start time.
//
//	go run github.com/kitsch-9527/wcorefx/examples/processes
//
// Command processes lists the running processes of Windows.
package main

import (
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/kitsch-9527/wcorefx/process"
)

func main() {
	entries, err := process.List()
	check(err)
	sort.Slice(entries, func(i, j int) bool { return entries[i].PID < entries[j].PID })

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PID\tPPID\tSession\tStarted\tName")
	for _, entry := range entries {
		session, started := "-", "-"
		// The processes of other accounts and of other sessions stay
		// closed to a caller without administrator rights.
		if p, err := process.Open(entry.PID); err == nil {
			session, started = sessionOf(p), startedAt(p)
			p.Close()
		}
		fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\n", entry.PID, entry.ParentPID, session, started, entry.Name)
	}
	check(w.Flush())
}

// sessionOf returns the ID of the session of the process, or "-" when
// Windows does not report it.
func sessionOf(p *process.Process) string {
	id, err := p.SessionID()
	if err != nil {
		return "-"
	}
	return strconv.FormatUint(uint64(id), 10)
}

// startedAt returns the time at which the process was created, or "-" when
// Windows does not report it.
func startedAt(p *process.Process) string {
	times, err := p.Times()
	if err != nil {
		return "-"
	}
	return times.Creation.Format(time.RFC3339)
}

// check exits the program when err reports a failure.
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
