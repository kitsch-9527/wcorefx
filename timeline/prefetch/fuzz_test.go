//go:build windows

package prefetch

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, minPfSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parse(data, "fuzz.pf")
	})
}
