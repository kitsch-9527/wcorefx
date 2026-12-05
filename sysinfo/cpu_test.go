//go:build windows

package sysinfo

import (
	"testing"
)

func TestTotalCPUTimes(t *testing.T) {
	ct, err := TotalCPUTimes()
	if err != nil {
		t.Fatalf("TotalCPUTimes() failed: %v", err)
	}
	if ct.Idle <= 0 {
		t.Errorf("Idle = %f, want > 0", ct.Idle)
	}
	if ct.User <= 0 {
		t.Errorf("User = %f, want > 0", ct.User)
	}
	if ct.System <= 0 {
		t.Errorf("System = %f, want > 0", ct.System)
	}
	t.Logf("TotalCPUTimes: Idle=%.2fs User=%.2fs System=%.2fs", ct.Idle, ct.User, ct.System)
}
