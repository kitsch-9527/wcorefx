//go:build windows

package sysinfo

import (
	"testing"
)

func TestSwapMemory(t *testing.T) {
	sm, err := GetSwapMemory()
	if err != nil {
		t.Fatalf("GetSwapMemory() failed: %v", err)
	}
	if sm.Total == 0 && sm.Free == 0 {
		t.Log("Swap total is 0 (no page file configured), skipping value checks")
		return
	}
	t.Logf("SwapMemory: Total=%d MB, Used=%d MB, Free=%d MB, UsedPercent=%.1f%%",
		sm.Total>>20, sm.Used>>20, sm.Free>>20, sm.UsedPercent)
}

func TestExtendedMemory(t *testing.T) {
	em, err := GetExtendedMemory()
	if err != nil {
		t.Fatalf("ExtendedMemory() failed: %v", err)
	}
	if em.CommitLimit == 0 {
		t.Error("CommitLimit = 0, want > 0")
	}
	if em.VirtualTotal == 0 {
		t.Error("VirtualTotal = 0, want > 0")
	}
	t.Logf("ExtendedMemory: CommitLimit=%d MB, CommitTotal=%d MB, VirtualTotal=%d MB, VirtualAvail=%d MB",
		em.CommitLimit>>20, em.CommitTotal>>20, em.VirtualTotal>>20, em.VirtualAvail>>20)
}
