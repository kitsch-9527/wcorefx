//go:build windows

package srum

import "testing"

func TestParse(t *testing.T) {
	db, err := Parse(`C:\Windows\System32\sru\SRUDB.dat`)
	if err != nil {
		t.Skipf("SRUDB.dat not accessible: %v", err)
	}
	t.Logf("Network usages: %d", len(db.NetworkUsages))
	t.Logf("Energy usages: %d", len(db.EnergyUsages))
	t.Logf("App usages: %d", len(db.AppUsages))
}
