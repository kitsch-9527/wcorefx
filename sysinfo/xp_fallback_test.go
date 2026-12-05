//go:build windows

package sysinfo

import (
	"testing"
)

// ── BootTime fallback ──────────────────────────────────────────

func TestGetTickCount_Fallback(t *testing.T) {
	v64 := getTickCount64()
	if v64 == 0 {
		t.Error("getTickCount64() returned 0 on Win7+ system")
	}

	v32 := getTickCount32()
	if v32 == 0 {
		t.Error("getTickCount32() returned 0 on all Windows should work")
	}

	diff := v64 - v32
	if diff > 100 {
		t.Logf("getTickCount64()=%d getTickCount32()=%d diff=%d (acceptable on slow systems)", v64, v32, diff)
	}

	t.Logf("TickCount64=%d TickCount32=%d", v64, v32)
}

// ── CoreCount fallback ─────────────────────────────────────────

func TestNativeSystemInfoProcessorCount(t *testing.T) {
	info := getNativeSystemInfo()
	if info.NumberOfProcessors() == 0 {
		t.Error("GetNativeSystemInfo.NumberOfProcessors() = 0, want > 0")
	}
	t.Logf("GetNativeSystemInfo.NumberOfProcessors() = %d", info.NumberOfProcessors())
}

func TestLogicalCPUCount_Fallback(t *testing.T) {
	c := LogicalCPUCount()
	if c <= 0 {
		t.Errorf("LogicalCPUCount() = %d, want > 0 (fallback should provide value)", c)
	}
	t.Logf("LogicalCPUCount() = %d", c)

	fallback := int(getNativeSystemInfo().NumberOfProcessors())
	if fallback <= 0 {
		t.Error("fallback getNativeSystemInfo().NumberOfProcessors() = 0")
	}

	t.Logf("LogicalCPUCount=%d NativeSystemInfo.NumberOfProcessors=%d", c, fallback)
}
