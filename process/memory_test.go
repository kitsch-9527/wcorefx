//go:build windows

package process

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func TestMemoryReadAt(t *testing.T) {
	p := self(t)
	memory, err := p.Memory()
	if err != nil {
		t.Fatalf("Memory() failed: %v", err)
	}
	defer memory.Close()
	if memory.PID() != p.PID() {
		t.Errorf("PID() = %d, want %d", memory.PID(), p.PID())
	}

	// The image of the executable starts at its base address with the
	// signature of a DOS header.
	modules, err := p.Modules()
	if err != nil {
		t.Fatalf("Modules() failed: %v", err)
	}
	header := make([]byte, 2)
	if n, err := memory.ReadAt(header, int64(modules[0].Base)); err != nil || n != len(header) {
		t.Fatalf("ReadAt() at the base address of the executable failed: %d, %v", n, err)
	}
	if string(header) != "MZ" {
		t.Errorf("the executable starts with %q, want %q", header, "MZ")
	}

	tests := []struct {
		name string
		off  int64
	}{
		{"an address without memory", 0x10},
		{"a negative address", -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if n, err := memory.ReadAt(make([]byte, 16), tt.off); err == nil {
				t.Errorf("ReadAt() at %d returned %d and no error, want an error", tt.off, n)
			}
		})
	}

	// A buffer without a byte needs no memory.
	if n, err := memory.ReadAt(nil, 0); n != 0 || err != nil {
		t.Errorf("ReadAt() of no byte = %d, %v; want 0, <nil>", n, err)
	}
}

func TestMemoryClose(t *testing.T) {
	memory, err := self(t).Memory()
	if err != nil {
		t.Fatalf("Memory() failed: %v", err)
	}
	if err := memory.Close(); err != nil {
		t.Errorf("Close() failed: %v", err)
	}
	// Close of a memory that it has released reports no error.
	if err := memory.Close(); err != nil {
		t.Errorf("Close() after Close failed: %v", err)
	}
	// The handle is gone, so a read no longer reaches the process.
	if n, err := memory.ReadAt(make([]byte, 16), 0x10); err == nil {
		t.Errorf("ReadAt() after Close returned %d and no error, want an error", n)
	}
}

func TestMemoryRegions(t *testing.T) {
	memory, err := self(t).Memory()
	if err != nil {
		t.Fatalf("Memory() failed: %v", err)
	}
	defer memory.Close()

	regions, err := memory.Regions()
	if err != nil {
		t.Fatalf("Regions() failed: %v", err)
	}
	if len(regions) == 0 {
		t.Fatal("Regions() returned no region")
	}

	modules, err := self(t).Modules()
	if err != nil {
		t.Fatalf("Modules() failed: %v", err)
	}
	// The header of the executable lies in a region that holds an image.
	base := uintptr(modules[0].Base)
	var image bool
	for i, region := range regions {
		if region.Address < minAddress {
			t.Errorf("the region %d starts at %#x, want an address from %#x", i, region.Address, minAddress)
		}
		if region.Size == 0 {
			t.Errorf("the region at %#x has the size 0", region.Address)
		}
		// The regions are in the order of their addresses.
		if i > 0 && region.Address < regions[i-1].Address+regions[i-1].Size {
			t.Errorf("the region at %#x lies in the region before it, at %#x", region.Address, regions[i-1].Address)
		}
		if region.Address <= base && base < region.Address+region.Size {
			if region.Type != TypeImage {
				t.Errorf("the region at %#x, which holds the executable, has the type %v, want image", region.Address, region.Type)
			}
			image = true
		}
	}
	if !image {
		t.Errorf("Regions() has no region at %#x, where the executable lies", modules[0].Base)
	}
}

func TestProtect(t *testing.T) {
	tests := []struct {
		protect    Protect
		want       string
		executable bool
		writable   bool
	}{
		{ProtectNoAccess, "no access", false, false},
		{ProtectReadOnly, "read", false, false},
		{ProtectReadWrite, "read write", false, true},
		{ProtectWriteCopy, "write copy", false, true},
		{ProtectExecute, "execute", true, false},
		{ProtectExecuteRead, "execute read", true, false},
		{ProtectExecuteReadWrite, "execute read write", true, true},
		{ProtectExecuteWriteCopy, "execute write copy", true, true},
		{ProtectExecuteRead | ProtectGuard, "execute read|guard", true, false},
		{ProtectReadWrite | ProtectNoCache | ProtectWriteCombine, "read write|no cache|write combine", false, true},
		{ProtectGuard, "guard", false, false},
		{Protect(0), "Protect(0)", false, false},
		{Protect(0x8000), "Protect(32768)", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.protect.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
			if got := tt.protect.Executable(); got != tt.executable {
				t.Errorf("Executable() = %v, want %v", got, tt.executable)
			}
			if got := tt.protect.Writable(); got != tt.writable {
				t.Errorf("Writable() = %v, want %v", got, tt.writable)
			}
		})
	}
}

func TestMemoryTypeString(t *testing.T) {
	tests := []struct {
		typ  MemoryType
		want string
	}{
		{TypeImage, "image"},
		{TypeMapped, "mapped"},
		{TypePrivate, "private"},
		{MemoryType(0x10000), "MemoryType(65536)"},
	}
	for _, tt := range tests {
		if got := tt.typ.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestPriorityClassString(t *testing.T) {
	tests := []struct {
		class PriorityClass
		want  string
	}{
		{PriorityIdle, "idle"},
		{PriorityBelowNormal, "below normal"},
		{PriorityNormal, "normal"},
		{PriorityAboveNormal, "above normal"},
		{PriorityHigh, "high"},
		{PriorityRealtime, "realtime"},
		{PriorityClass(0x8000), "PriorityClass(32768)"},
	}
	for _, tt := range tests {
		if got := tt.class.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestProtectionSignerString(t *testing.T) {
	tests := []struct {
		signer ProtectionSigner
		want   string
	}{
		{SignerNone, "none"},
		{SignerAuthenticode, "Authenticode"},
		{SignerCodeGen, "code generation"},
		{SignerAntimalware, "antimalware"},
		{SignerLsa, "LSA"},
		{SignerWindows, "Windows"},
		{SignerWinTcb, "WinTcb"},
		{SignerWinSystem, "WinSystem"},
		{SignerApp, "app"},
		{ProtectionSigner(9), "ProtectionSigner(9)"},
	}
	for _, tt := range tests {
		if got := tt.signer.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestNotExistError(t *testing.T) {
	err := NotExistError{PID: 42}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Error("NotExistError does not match fs.ErrNotExist")
	}
	if !strings.Contains(err.Error(), "42") {
		t.Errorf("Error() = %q, want the process ID in it", err)
	}
}
