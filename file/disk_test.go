//go:build windows

package file

import (
	"testing"
)

func TestDiskIOCounters(t *testing.T) {
	di, err := GetDiskIOCounters("C:")
	if err != nil {
		t.Fatalf("GetDiskIOCounters(\"C:\") failed: %v", err)
	}
	if di.ReadBytes == 0 && di.WriteBytes == 0 {
		t.Log("Disk C: has zero I/O counters (may be idle)")
	}
	t.Logf("DiskIOCounters(C:): ReadBytes=%d WriteBytes=%d ReadCount=%d WriteCount=%d ReadTime=%dms WriteTime=%dms",
		di.ReadBytes, di.WriteBytes, di.ReadCount, di.WriteCount, di.ReadTime, di.WriteTime)
}
