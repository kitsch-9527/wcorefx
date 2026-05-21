//go:build windows

package sec

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyUnsignedFile_ReturnsUnsignedStatus(t *testing.T) {
	dir := t.TempDir()
	unsignedFile := filepath.Join(dir, "unsigned.txt")
	if err := os.WriteFile(unsignedFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	info, err := VerifyFileSignature(unsignedFile)
	if err != nil {
		t.Fatalf("VerifyFileSignature failed: %v", err)
	}
	if info.Status != StatusUnsigned {
		t.Errorf("Status = %v (%d), want StatusUnsigned (%d)", info.Status, info.Status, StatusUnsigned)
	}
	if info.SubjectCN != "" {
		t.Errorf("SubjectCN = %q, want empty for unsigned file", info.SubjectCN)
	}
}

func TestVerifyNonExistentPath_ReturnsError(t *testing.T) {
	_, err := VerifyFileSignature(filepath.Join(t.TempDir(), "nonexistent.exe"))
	if err == nil {
		t.Fatal("expected error for non-existent file, got nil")
	}
	t.Logf("got expected error: %v", err)
}

func TestSignatureStatus_String(t *testing.T) {
	tests := []struct {
		status SignatureStatus
		want   string
	}{
		{StatusUnsigned, "unsigned"},
		{StatusValid, "valid"},
		{StatusInvalid, "invalid"},
		{SignatureStatus(99), "SignatureStatus(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.status.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSignatureStatus_GoString(t *testing.T) {
	tests := []struct {
		status SignatureStatus
		want   string
	}{
		{StatusUnsigned, "StatusUnsigned"},
		{StatusValid, "StatusValid"},
		{StatusInvalid, "StatusInvalid"},
		{SignatureStatus(99), "SignatureStatus(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.status.GoString(); got != tt.want {
				t.Errorf("GoString() = %q, want %q", got, tt.want)
			}
			// Verify consistency with %#v formatting
			formatted := fmt.Sprintf("%#v", tt.status)
			if formatted != tt.want {
				t.Errorf("%%#v = %q, want %q", formatted, tt.want)
			}
		})
	}
}

func TestVerifySignedSystemDLL_ReturnsValidWithSignerInfo(t *testing.T) {
	// Use kernel32.dll which is always embedded-signed on Windows
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")

	info, err := VerifyFileSignature(path)
	if err != nil {
		t.Fatalf("VerifyFileSignature failed: %v", err)
	}
	if info.Status != StatusValid {
		t.Fatalf("Status = %v (%d), want StatusValid (%d)", info.Status, info.Status, StatusValid)
	}
	if info.SubjectCN == "" {
		t.Error("SubjectCN is empty, expected a signer name")
	}
	if info.IssuerCN == "" {
		t.Error("IssuerCN is empty, expected an issuer name")
	}
	if info.Serial == "" {
		t.Error("Serial is empty, expected serial number")
	}
	t.Logf("SubjectCN=%q SubjectO=%q IssuerCN=%q IssuerO=%q Serial=%q Timestamp=%q",
		info.SubjectCN, info.SubjectO, info.IssuerCN, info.IssuerO, info.Serial, info.Timestamp)
	if info.Timestamp == "" {
		t.Error("Timestamp is empty, expected a timestamp from embedded-signed system DLL")
	}
}
