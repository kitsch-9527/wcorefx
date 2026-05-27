//go:build windows && 386

package memscan

import (
	"os"
	"testing"
)

func TestScanRegions64_FindsRegionsInSelf(t *testing.T) {
	pid := uint32(os.Getpid())
	var count int
	err := scanRegions64(pid, func(region MemoryRegion64) (bool, error) {
		count++
		return true, nil
	})
	if err != nil {
		t.Fatalf("scanRegions64 failed: %v", err)
	}
	if count == 0 {
		t.Fatal("scanRegions64 found no committed regions in current process")
	}
	t.Logf("scanRegions64 found %d committed regions", count)
}

func TestScanRegions64_FirstRegionReadable(t *testing.T) {
	pid := uint32(os.Getpid())
	var firstRegion *MemoryRegion64
	err := scanRegions64(pid, func(region MemoryRegion64) (bool, error) {
		firstRegion = &MemoryRegion64{
			BaseAddress:       region.BaseAddress,
			RegionSize:        region.RegionSize,
			Protect:           region.Protect,
			State:             region.State,
			Type:              region.Type,
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("scanRegions64 failed to find first region: %v", err)
	}
	if firstRegion == nil {
		t.Fatal("no committed regions found")
	}
	t.Logf("First region: Base=0x%X Size=%d Protect=0x%X", firstRegion.BaseAddress, firstRegion.RegionSize, firstRegion.Protect)

	if firstRegion.BaseAddress == 0 {
		t.Fatal("first region has zero base address")
	}
	if firstRegion.RegionSize == 0 {
		t.Fatal("first region has zero size")
	}
}

func TestIs64BitProcess_Self(t *testing.T) {
	pid := uint32(os.Getpid())
	is64 := is64BitProcess(pid)
	// Self should always be queryable; result depends on whether the 386 test binary
	// is running under WoW64 (it will be on a 64-bit OS).
	t.Logf("is64BitProcess(self=%d) = %v", pid, is64)
}

func TestMemoryRegion64_DefaultZero(t *testing.T) {
	var r MemoryRegion64
	if r.BaseAddress != 0 {
		t.Fatal("MemoryRegion64 zero value should have BaseAddress=0")
	}
}
