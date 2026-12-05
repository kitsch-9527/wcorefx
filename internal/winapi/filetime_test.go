//go:build windows

package winapi

import (
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestFiletimeToTime(t *testing.T) {
	tests := []struct {
		name string
		in   windows.Filetime
		want time.Time
	}{
		{name: "zero", in: windows.Filetime{}, want: time.Time{}},
		{
			// 116444736000000000 intervals of 100 ns: the Unix epoch.
			name: "Unix epoch",
			in:   windows.Filetime{LowDateTime: 0xd53e8000, HighDateTime: 0x019db1de},
			want: time.Unix(0, 0).UTC(),
		},
		{
			// 129079947400000000 intervals: 2010-01-15T02:05:40Z.
			name: "after the epoch",
			in:   windows.Filetime{LowDateTime: 0x3c673200, HighDateTime: 0x01ca9587},
			want: time.Date(2010, time.January, 15, 2, 5, 40, 0, time.UTC),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FiletimeToTime(tt.in); !got.Equal(tt.want) {
				t.Errorf("FiletimeToTime(%+v) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}
