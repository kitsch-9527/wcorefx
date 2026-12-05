//go:build windows

// Package testutil provides helpers shared by the tests of the repository.
package testutil

import (
	"os"
	"testing"
)

// StateChanging skips t unless tests that change system state were asked for.
// Set the WCOREFX_STATE_TESTS environment variable to a value other than "0"
// to run them. Examples are tests that adjust the privileges of the test
// process or write to the registry.
func StateChanging(t *testing.T) {
	t.Helper()
	if v := os.Getenv("WCOREFX_STATE_TESTS"); v == "" || v == "0" {
		t.Skip("changes system state; set WCOREFX_STATE_TESTS=1 to run")
	}
}
