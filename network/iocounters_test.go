//go:build windows

package network

import (
	"testing"
)

func TestGetNetIOCounters(t *testing.T) {
	counters, err := GetNetIOCounters()
	if err != nil {
		t.Fatalf("GetNetIOCounters() failed: %v", err)
	}
	if len(counters) == 0 {
		t.Error("GetNetIOCounters() returned empty list, expected at least one interface")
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
