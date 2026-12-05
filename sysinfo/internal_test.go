//go:build windows

package sysinfo

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestCountRelations(t *testing.T) {
	core := relationRecord(0, 0)
	// A record of another relationship with a payload, as Windows returns
	// it for a processor package.
	package_ := relationRecord(3, 24)
	truncated := core[:5]

	tests := []struct {
		name string
		in   []byte
		want int
	}{
		{name: "no records", in: nil, want: 0},
		{name: "one core", in: core, want: 1},
		{
			name: "several cores between other records",
			in:   bytes.Join([][]byte{package_, core, core, package_}, nil),
			want: 2,
		},
		{name: "only other relationships", in: bytes.Join([][]byte{package_, package_}, nil), want: 0},
		{name: "truncated record ends the list", in: bytes.Join([][]byte{core, truncated, core}, nil), want: 1},
		{name: "size below the header ends the list", in: []byte{0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := countRelations(tt.in, relationProcessorCore); got != tt.want {
				t.Errorf("countRelations(% x) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

// relationRecord returns a SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX record of
// the relationship with payload bytes after the header.
func relationRecord(relationship uint32, payload int) []byte {
	record := make([]byte, relationHeaderSize+payload)
	binary.LittleEndian.PutUint32(record, relationship)
	binary.LittleEndian.PutUint32(record[4:], uint32(len(record)))
	return record
}
