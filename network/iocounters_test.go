//go:build windows

package network

import (
	"testing"
)

func TestGetNetIOCounters(t *testing.T) {
	counters, err := NetIO()
	if err != nil {
		t.Fatalf("NetIO() failed: %v", err)
	}
	if len(counters) == 0 {
		t.Error("NetIO() returned no interface")
	}
	for _, c := range counters {
		if c.Name == "" {
			t.Error("Found interface with empty name")
			continue
		}
		t.Logf("NetIOCounters: Name=%s Sent=%d Recv=%d",
			c.Name, c.BytesSent, c.BytesRecv)
	}
}
