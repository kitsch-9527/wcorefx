//go:build windows

package sysinfo

import (
	"testing"
)

func TestLogicalCPUCount(t *testing.T) {
	c := LogicalCPUCount()
	if c <= 0 {
		t.Errorf("LogicalCPUCount() = %d, want > 0", c)
	}
	t.Logf("LogicalCPUCount() = %d", c)
}

func TestPhysicalCPUCount(t *testing.T) {
	c := PhysicalCPUCount()
	if c <= 0 {
		t.Errorf("PhysicalCPUCount() = %d, want > 0", c)
	}
	t.Logf("PhysicalCPUCount() = %d", c)
}

func TestGetCPUInfo(t *testing.T) {
	info, err := GetCPUInfo()
	if err != nil {
		t.Fatalf("GetCPUInfo() failed: %v", err)
	}
	if info.LogicalCount <= 0 {
		t.Errorf("LogicalCount = %d, want > 0", info.LogicalCount)
	}
	if info.Cores <= 0 {
		t.Errorf("Cores = %d, want > 0", info.Cores)
	}
	if info.Arch == "" {
		t.Error("Arch returned empty string")
	}
	t.Logf("CPUInfo: Model=%q Vendor=%q Cores=%d Logical=%d MaxMHz=%.0f Arch=%s",
		info.ModelName, info.VendorID, info.Cores, info.LogicalCount, info.MaxMHz, info.Arch)
}

func TestGetProcInfo(t *testing.T) {
	pi := GetProcInfo()
	if pi == nil {
		t.Fatal("GetProcInfo() returned nil")
	}
	if pi.LogicalCount <= 0 {
		t.Errorf("LogicalCount = %d, want > 0", pi.LogicalCount)
	}
	if pi.PhysicalCount <= 0 {
		t.Errorf("PhysicalCount = %d, want > 0", pi.PhysicalCount)
	}
	if pi.ArchName == "" {
		t.Error("ArchName is empty")
	}
	t.Logf("GetProcInfo: LogicalCount=%d PhysicalCount=%d Arch=%s",
		pi.LogicalCount, pi.PhysicalCount, pi.ArchName)
}

func TestKernelArch(t *testing.T) {
	arch, err := KernelArch()
	if err != nil {
		t.Fatalf("KernelArch() failed: %v", err)
	}
	if arch == "" {
		t.Error("KernelArch() returned empty string")
	}
	t.Logf("KernelArch() = %s", arch)
}
