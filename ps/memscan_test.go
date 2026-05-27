//go:build windows

package ps

import (
	"os"
	"testing"
	"unsafe"
)

func TestReadRegion_ReadsFirstRegion(t *testing.T) {
	pid := uint32(os.Getpid())
	var firstRegion *MemoryRegion
	err := ScanRegions(pid, func(region MemoryRegion) (bool, error) {
		firstRegion = &MemoryRegion{
			BaseAddress: region.BaseAddress,
			RegionSize:  region.RegionSize,
			Protect:     region.Protect,
			State:       region.State,
			Type:        region.Type,
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("ScanRegions failed to find first region: %v", err)
	}
	if firstRegion == nil {
		t.Fatal("no committed regions found to read")
	}

	data, err := ReadRegion(pid, *firstRegion)
	if err != nil {
		t.Fatalf("ReadRegion failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("ReadRegion returned empty data")
	}
	t.Logf("Read %d bytes from region at 0x%X (size=%d)", len(data), firstRegion.BaseAddress, firstRegion.RegionSize)
}

func TestScanRegions_FindsRegionsInSelf(t *testing.T) {
	pid := uint32(os.Getpid())
	var count int
	err := ScanRegions(pid, func(region MemoryRegion) (bool, error) {
		count++
		return true, nil
	})
	if err != nil {
		t.Fatalf("ScanRegions failed: %v", err)
	}
	if count == 0 {
		t.Fatal("ScanRegions found no committed regions in current process")
	}
	t.Logf("Found %d committed regions", count)
}
