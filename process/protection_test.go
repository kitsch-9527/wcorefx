//go:build windows

package process

import (
	"os"
	"testing"
)

func TestProtectionLevel(t *testing.T) {
	pid := uint32(os.Getpid())

	prot, err := ProtectionLevel(pid)
	if err != nil {
		t.Skipf("ProtectionLevel not supported (may require Win8.1+): %v", err)
		return
	}

	if prot == nil {
		t.Log("Process is unprotected (nil returned)")
	} else {
		t.Logf("Process protection: Level=%d, Type=%d, Signer=%d (raw=0x%02x)",
			prot.Level, prot.Type, prot.Signer, prot.Raw)

		if prot.Level > 2 {
			t.Errorf("unexpected Level value %d (expected 0-2)", prot.Level)
		}
		if prot.Type > 1 {
			t.Errorf("unexpected Type value %d (expected 0-1)", prot.Type)
		}
		if prot.Signer > 8 {
			t.Errorf("unexpected Signer value %d (expected 0-8)", prot.Signer)
		}
	}
}
