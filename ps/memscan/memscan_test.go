//go:build windows

package memscan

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

func TestProtect_HasExecute(t *testing.T) {
	tests := []struct {
		name string
		p    Protect
		want bool
	}{
		{"ProtectExecute", ProtectExecute, true},
		{"ProtectExecuteRead", ProtectExecuteRead, true},
		{"ProtectExecuteReadWrite", ProtectExecuteReadWrite, true},
		{"ProtectExecuteWriteCopy", ProtectExecuteWriteCopy, true},
		{"ProtectNoAccess", ProtectNoAccess, false},
		{"ProtectReadonly", ProtectReadonly, false},
		{"ProtectReadWrite", ProtectReadWrite, false},
		{"ProtectWriteCopy", ProtectWriteCopy, false},
		{"ProtectGuard", ProtectGuard, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.p.HasExecute()
			if got != tt.want {
				t.Errorf("HasExecute() = %v, want %v (value=0x%X)", got, tt.want, uint32(tt.p))
			}
		})
	}
}

func TestProtect_HasWrite(t *testing.T) {
	tests := []struct {
		name string
		p    Protect
		want bool
	}{
		{"ProtectReadWrite", ProtectReadWrite, true},
		{"ProtectWriteCopy", ProtectWriteCopy, true},
		{"ProtectExecuteReadWrite", ProtectExecuteReadWrite, true},
		{"ProtectExecuteWriteCopy", ProtectExecuteWriteCopy, true},
		{"ProtectNoAccess", ProtectNoAccess, false},
		{"ProtectReadonly", ProtectReadonly, false},
		{"ProtectExecute", ProtectExecute, false},
		{"ProtectExecuteRead", ProtectExecuteRead, false},
		{"ProtectGuard", ProtectGuard, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.p.HasWrite()
			if got != tt.want {
				t.Errorf("HasWrite() = %v, want %v (value=0x%X)", got, tt.want, uint32(tt.p))
			}
		})
	}
}

func TestProtect_IsWX(t *testing.T) {
	tests := []struct {
		name string
		p    Protect
		want bool
	}{
		{"ProtectExecuteReadWrite", ProtectExecuteReadWrite, true},
		{"ProtectExecuteWriteCopy", ProtectExecuteWriteCopy, true},
		{"ProtectNoAccess", ProtectNoAccess, false},
		{"ProtectReadonly", ProtectReadonly, false},
		{"ProtectReadWrite", ProtectReadWrite, false},
		{"ProtectWriteCopy", ProtectWriteCopy, false},
		{"ProtectExecute", ProtectExecute, false},
		{"ProtectExecuteRead", ProtectExecuteRead, false},
		{"ProtectGuard", ProtectGuard, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.p.IsWX()
			if got != tt.want {
				t.Errorf("IsWX() = %v, want %v (value=0x%X)", got, tt.want, uint32(tt.p))
			}
		})
	}
}

func TestAllocationProtect_InScanRegions(t *testing.T) {
	pid := uint32(os.Getpid())
	var found bool
	err := ScanRegions(pid, func(region MemoryRegion) (bool, error) {
		if region.AllocationProtect != 0 {
			found = true
			t.Logf("Region at 0x%X: AllocationProtect=0x%X", region.BaseAddress, region.AllocationProtect)
		}
		return true, nil
	})
	if err != nil {
		t.Fatalf("ScanRegions failed: %v", err)
	}
	if !found {
		t.Error("no regions had a non-zero AllocationProtect")
	}
}

func TestReadProcessMemory_ReadsSelf(t *testing.T) {
	pid := uint32(os.Getpid())
	want := uint64(0xDEADBEEFCAFEBABE)
	addr := uintptr(unsafe.Pointer(&want))

	data, err := ReadProcessMemory(pid, addr, 8)
	if err != nil {
		t.Fatalf("ReadProcessMemory failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("ReadProcessMemory returned empty data")
	}
	got := *(*uint64)(unsafe.Pointer(&data[0]))
	if got != want {
		t.Errorf("ReadProcessMemory returned wrong data: got 0x%X, want 0x%X", got, want)
	}
	t.Logf("Read %d bytes from 0x%X", len(data), addr)
}

func TestReadProcessMemory_ZeroSize(t *testing.T) {
	pid := uint32(os.Getpid())
	_, err := ReadProcessMemory(pid, 0, 0)
	if err == nil {
		t.Fatal("expected error for zero size, got nil")
	}
	t.Logf("Got expected error: %v", err)
}
