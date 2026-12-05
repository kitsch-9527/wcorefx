//go:build windows

package winapi

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestLookupSIDAccount_LocalSystem(t *testing.T) {
	// S-1-5-18 = NT AUTHORITY\SYSTEM
	sid, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		t.Fatalf("StringToSid failed: %v", err)
	}
	domain, name, err := LookupSIDAccount(sid)
	if err != nil {
		t.Fatalf("LookupSIDAccount failed: %v", err)
	}
	if name != "SYSTEM" {
		t.Errorf("name = %q, want %q", name, "SYSTEM")
	}
	if domain != "NT AUTHORITY" {
		t.Errorf("domain = %q, want %q", domain, "NT AUTHORITY")
	}
	t.Logf("S-1-5-18 -> %s\\%s", domain, name)
}

func TestLookupSIDAccount_Administrators(t *testing.T) {
	// S-1-5-32-544 = BUILTIN\Administrators
	sid, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatalf("StringToSid failed: %v", err)
	}
	domain, name, err := LookupSIDAccount(sid)
	if err != nil {
		t.Fatalf("LookupSIDAccount failed: %v", err)
	}
	if name != "Administrators" {
		t.Errorf("name = %q, want %q", name, "Administrators")
	}
	t.Logf("S-1-5-32-544 -> %s\\%s", domain, name)
}

func TestLookupSIDAccount_Everyone(t *testing.T) {
	// S-1-1-0 = Everyone
	sid, err := windows.StringToSid("S-1-1-0")
	if err != nil {
		t.Fatalf("StringToSid failed: %v", err)
	}
	domain, name, err := LookupSIDAccount(sid)
	if err != nil {
		t.Fatalf("LookupSIDAccount failed: %v", err)
	}
	if name == "" {
		t.Error("expected non-empty name for Everyone")
	}
	t.Logf("S-1-1-0 -> %s\\%s", domain, name)
}

func TestLookupSIDAccount_NullSid(t *testing.T) {
	// S-1-0-0 = Null SID (unresolvable)
	sid, err := windows.StringToSid("S-1-0-0")
	if err != nil {
		t.Fatalf("StringToSid failed: %v", err)
	}
	_, _, err = LookupSIDAccount(sid)
	if err == nil {
		t.Log("Null SID resolved (unexpected but not a failure)")
	} else {
		t.Logf("Null SID correctly rejected: %v", err)
	}
}

func TestLookupSIDAccountEx_LocalSystem(t *testing.T) {
	sid, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		t.Fatalf("StringToSid failed: %v", err)
	}
	domain, name, sidType, err := LookupSIDAccountEx(sid)
	if err != nil {
		t.Fatalf("LookupSIDAccountEx failed: %v", err)
	}
	if name != "SYSTEM" {
		t.Errorf("name = %q, want %q", name, "SYSTEM")
	}
	// S-1-5-18 is SidTypeWellKnownGroup (5), not SidTypeUser (1)
	if sidType == 0 {
		t.Error("sidType = 0, expected non-zero")
	}
	t.Logf("S-1-5-18 -> %s\\%s (type=%d)", domain, name, sidType)
}

func TestLookupSIDAccount_RoundTrip(t *testing.T) {
	// Verify that calling both LookupSIDAccount and LookupSIDAccountEx
	// on the same SID returns consistent results.
	sid, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatalf("StringToSid failed: %v", err)
	}

	d1, n1, err := LookupSIDAccount(sid)
	if err != nil {
		t.Fatalf("LookupSIDAccount failed: %v", err)
	}
	d2, n2, _, err := LookupSIDAccountEx(sid)
	if err != nil {
		t.Fatalf("LookupSIDAccountEx failed: %v", err)
	}
	if d1 != d2 || n1 != n2 {
		t.Errorf("mismatch: LookupSIDAccount=%s\\%s, LookupSIDAccountEx=%s\\%s", d1, n1, d2, n2)
	}
}
