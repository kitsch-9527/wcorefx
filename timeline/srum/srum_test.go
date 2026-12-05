//go:build windows

package srum

import (
	"errors"
	"testing"
)

func TestParse(t *testing.T) {
	_, err := Parse(`C:\Windows\System32\sru\SRUDB.dat`)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Parse() error = %v, want ErrUnsupported", err)
	}
}
