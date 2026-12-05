//go:build windows

package security

import (
	"testing"

	"golang.org/x/sys/windows"
)

// TestTokenElevation_Fallback verifies that TokenElevation works on current OS
// and that its result is consistent with IsAdmin(). On XP, TokenElevation
// falls back to IsAdmin() when the TokenElevation info class is not available.
func TestTokenElevation_Fallback(t *testing.T) {
	elev, err := TokenElevation(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("TokenElevation failed on Win7+: %v", err)
	}

	admin, err := IsAdmin()
	if err != nil {
		t.Fatalf("IsAdmin failed: %v", err)
	}

	// TokenIsElevated=1 means admin, 0 means not admin
	isElevated := elev.TokenIsElevated != 0
	if isElevated != admin {
		t.Errorf("TokenElevation says elevated=%v but IsAdmin=%v (should match)", isElevated, admin)
	}

	t.Logf("TokenElevation: TokenIsElevated=%d IsAdmin=%v", elev.TokenIsElevated, admin)
}
