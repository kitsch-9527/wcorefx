//go:build windows

package bam

import "testing"

func TestParseFromSystem(t *testing.T) {
	entries, err := ParseFromSystem()
	if err != nil {
		t.Fatalf("ParseFromSystem() error = %v", err)
	}
	t.Logf("Found %d BAM entries", len(entries))
	for _, e := range entries {
		if e.Path == "" {
			t.Error("BAM entry with empty Path")
		}
	}
}
