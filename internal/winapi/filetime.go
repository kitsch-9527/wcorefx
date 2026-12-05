//go:build windows

package winapi

import (
	"time"

	"golang.org/x/sys/windows"
)

// FiletimeToTime converts a FILETIME into a time in UTC. The zero FILETIME,
// which Windows reports for an event that has not happened, becomes the zero
// time.
func FiletimeToTime(ft windows.Filetime) time.Time {
	if ft.LowDateTime == 0 && ft.HighDateTime == 0 {
		return time.Time{}
	}
	return time.Unix(0, ft.Nanoseconds()).UTC()
}
