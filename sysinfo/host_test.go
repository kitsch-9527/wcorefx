//go:build windows

package sysinfo

import (
	"testing"
)

func TestHostInfo(t *testing.T) {
	hi, err := GetHostInfo()
	if err != nil {
		t.Fatalf("GetHostInfo() failed: %v", err)
	}
	if hi.Platform == "" {
		t.Error("Platform is empty")
	}
	if hi.Uptime == 0 {
		t.Error("Uptime = 0, want > 0")
	}
	if hi.KernelArch == "" {
		t.Error("KernelArch is empty")
	}
	t.Logf("HostInfo: Platform=%q Family=%q Ver=%q DisplayVer=%q Arch=%s HostID=%q Uptime=%d BootTime=%d",
		hi.Platform, hi.PlatformFamily, hi.PlatformVer, hi.DisplayVersion,
		hi.KernelArch, hi.HostID, hi.Uptime, hi.BootTime)
}
