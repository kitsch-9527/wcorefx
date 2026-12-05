//go:build windows

package lnk

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("L\x00\x00\x00"))
	f.Add(append([]byte{0x4c, 0, 0, 0}, make([]byte, 80)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		// A file of any content must give an error or an answer, not a
		// panic and not a read beyond the data.
		_, _ = parse(data)
	})
}
