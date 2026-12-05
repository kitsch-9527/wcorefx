//go:build windows

package shimcache

import (
	"encoding/binary"
	"testing"
)

func FuzzParseBlob(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0})
	count := make([]byte, 4)
	binary.LittleEndian.PutUint32(count, 256)
	f.Add(append(count, make([]byte, 32*256)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseBlob(data)
	})
}
