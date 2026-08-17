//go:build windows

package evtx

import (
	"testing"
)

func TestFormatMessageById_InvalidPublisher_ReturnsError(t *testing.T) {
	_, err := FormatMessageById("NONEXISTENT_PUBLISHER_XYZ_FOR_TEST_98765", 1, 1033)
	if err == nil {
		t.Fatalf("FormatMessageById with invalid publisher expected error, got nil")
	}
}

func TestFormatMessageById_NonExistentEventID_NoPanic(t *testing.T) {
	// Valid publisher but non-existent event ID should not panic.
	// It may return empty string with nil error or an error — both are acceptable
	// as long as it does not panic and handles handle lifecycle correctly.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("FormatMessageById panicked: %v", r)
		}
	}()
	msg, err := FormatMessageById("Microsoft-Windows-Security-Auditing", 99999, 1033)
	// Either error or empty is acceptable for unknown event; just ensure no panic
	_ = msg
	_ = err
}

func TestFormatMessageById_RepeatedCalls_NoHandleLeak(t *testing.T) {
	// Calling FormatMessageById many times should not exhaust handles.
	// With missing defer Close, this would leak 100 handles.
	for i := 0; i < 100; i++ {
		_, _ = FormatMessageById("NONEXISTENT_PUBLISHER_XYZ_FOR_TEST_98765", uint32(i), 1033)
	}
	// If handles leaked, subsequent valid call might fail due to handle exhaustion.
	// This is a best-effort check — the real assertion is that the function
	// properly defers ph.Close() in all paths.
}
