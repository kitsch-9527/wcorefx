// Command processes lists the running processes with their parent, session
// and start time.
//
//	go run github.com/kitsch-9527/wcorefx/examples/processes
package main

import (
	"fmt"
	"log"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/kitsch-9527/wcorefx/process"
	"golang.org/x/sys/windows"
)

func main() {
	procs, err := process.List()
	if err != nil {
		log.Fatal(err)
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].ProcessID < procs[j].ProcessID })

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PID\tPPID\tSession\tStarted\tName")
	for _, p := range procs {
		fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\n",
			p.ProcessID,
			process.ParentID(p.ProcessID),
			sessionOf(p.ProcessID),
			startedAt(p.ProcessID),
			windows.UTF16ToString(p.ExeFile[:]),
		)
	}
	if err := w.Flush(); err != nil {
		log.Fatal(err)
	}
}

// sessionOf returns the session a process belongs to, or "-" when it cannot
// be read, which is the case for processes the caller has no access to.
func sessionOf(pid uint32) string {
	id, err := process.SessionID(pid)
	if err != nil {
		return "-"
	}
	return fmt.Sprint(id)
}

// startedAt returns the creation time of a process in local time, or "-"
// when it cannot be read.
func startedAt(pid uint32) string {
	t, err := process.Times(pid)
	if err != nil {
		return "-"
	}
	return time.Unix(0, t.CreationTime.Nanoseconds()).Format(time.RFC3339)
}
