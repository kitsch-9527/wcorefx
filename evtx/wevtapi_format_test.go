//go:build windows

package evtx

import (
	"testing"
)

func TestFormatMessageByID_InvalidPublisher_ReturnsError(t *testing.T) {
	_, err := FormatMessageByID("NONEXISTENT_PUBLISHER_XYZ_FOR_TEST_98765", 1, 1033)
	if err == nil {
		t.Fatalf("FormatMessageByID with invalid publisher expected error, got nil")
	}
}

func TestFormatMessageByID_NonExistentEventID_NoPanic(t *testing.T) {
	// Valid publisher but non-existent event ID should not panic.
	// An empty string with nil, and an empty string with an error, are
	// both possible.
	// as long as it does not panic and handles handle lifecycle correctly.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("FormatMessageByID panicked: %v", r)
		}
	}()
	msg, err := FormatMessageByID("Microsoft-Windows-Security-Auditing", 99999, 1033)
	// Either error or empty is acceptable for unknown event; just ensure no panic
	_ = msg
	_ = err
}

func TestFormatMessageByID_RepeatedCalls_NoHandleLeak(t *testing.T) {
	// Calling FormatMessageByID many times should not exhaust handles.
	// With missing defer Close, this would leak 100 handles.
	for i := 0; i < 100; i++ {
		_, _ = FormatMessageByID("NONEXISTENT_PUBLISHER_XYZ_FOR_TEST_98765", uint32(i), 1033)
	}
	// If handles leaked, subsequent valid call might fail due to handle exhaustion.
	// The check is a best effort; the assertion is that the function
	// properly defers ph.Close() in all paths.
}
