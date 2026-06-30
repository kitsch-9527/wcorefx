//go:build windows

package sec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyFileSignatures_KnownSignedFile_ReturnsAtLeastOneSigner(t *testing.T) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")

	fsig, err := VerifyFileSignatures(path)
	if err != nil {
		t.Fatalf("VerifyFileSignatures(%q) failed: %v", path, err)
	}
	if len(fsig.Signers) == 0 {
		t.Fatal("Signers is empty, expected at least one signer for kernel32.dll")
	}
	s := fsig.Signers[0]
	if s.SubjectCN == "" {
		t.Error("SubjectCN is empty for first signer")
	}
	if s.IssuerCN == "" {
		t.Error("IssuerCN is empty for first signer")
	}
	if s.Serial == "" {
		t.Error("Serial is empty for first signer")
	}
	if s.HashOID == "" {
		t.Error("HashOID is empty for first signer")
	}
	t.Logf("Signer[0]: SubjectCN=%q SubjectO=%q IssuerCN=%q IssuerO=%q Serial=%q HashOID=%q HashAlgo=%q Timestamp=%q",
		s.SubjectCN, s.SubjectO, s.IssuerCN, s.IssuerO, s.Serial, s.HashOID, s.HashAlgo, s.Timestamp)
}

func TestVerifyFileSignatures_UnsignedFile_ReturnsEmptySigners(t *testing.T) {
	dir := t.TempDir()
	unsignedFile := filepath.Join(dir, "unsigned.txt")
	if err := os.WriteFile(unsignedFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	fsig, err := VerifyFileSignatures(unsignedFile)
	if err != nil {
		t.Fatalf("VerifyFileSignatures failed: %v", err)
	}
	if len(fsig.Signers) != 0 {
		t.Errorf("Signers = %d items, want 0 for unsigned file", len(fsig.Signers))
	}
}

func TestVerifyFileSignatures_NonExistentPath_ReturnsError(t *testing.T) {
	_, err := VerifyFileSignatures(filepath.Join(t.TempDir(), "nonexistent.exe"))
	if err == nil {
		t.Fatal("expected error for non-existent file, got nil")
	}
	t.Logf("got expected error: %v", err)
}

func TestVerifyFileSignatures_MultipleSigners_ReflectsAllSigners(t *testing.T) {
	// Many Windows executables are dual-signed (SHA1 + SHA256).
	// kernel32.dll may have more than one signer on modern Windows.
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")

	fsig, err := VerifyFileSignatures(path)
	if err != nil {
		t.Fatalf("VerifyFileSignatures(%q) failed: %v", path, err)
	}
	if len(fsig.Signers) == 0 {
		t.Fatal("Signers is empty, expected at least one signer")
	}
	t.Logf("Found %d signer(s) for %s", len(fsig.Signers), path)
	for i, s := range fsig.Signers {
		t.Logf("  [%d] SubjectCN=%q HashOID=%q HashAlgo=%q Timestamp=%q IsValid=%v StatusMsg=%q",
			i, s.SubjectCN, s.HashOID, s.HashAlgo, s.Timestamp, s.IsValid, s.StatusMsg)
	}

	// All signers must have IsValid=true because WinVerifyTrust succeeded
	for i, s := range fsig.Signers {
		if !s.IsValid {
			t.Errorf("Signer[%d] IsValid=false, StatusMsg=%q", i, s.StatusMsg)
		}
	}
}

func TestVerifyFileSignatures_SigningTime_NotEmpty(t *testing.T) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")

	fsig, err := VerifyFileSignatures(path)
	if err != nil {
		t.Fatalf("VerifyFileSignatures(%q) failed: %v", path, err)
	}
	if fsig.SigningTime == "" {
		t.Error("SigningTime is empty, expected a timestamp")
	}
	// SigningTime should be RFC3339
	if !strings.Contains(fsig.SigningTime, "T") {
		t.Errorf("SigningTime=%q does not look like RFC3339", fsig.SigningTime)
	}
}

func TestSignerInfo_ZeroValues(t *testing.T) {
	var s SignerInfo
	if s.SubjectCN != "" {
		t.Errorf("zero SubjectCN should be empty, got %q", s.SubjectCN)
	}
	if s.Serial != "" {
		t.Errorf("zero Serial should be empty, got %q", s.Serial)
	}
	if s.HashOID != "" {
		t.Errorf("zero HashOID should be empty, got %q", s.HashOID)
	}
	if s.HashAlgo != "" {
		t.Errorf("zero HashAlgo should be empty, got %q", s.HashAlgo)
	}
	if s.IsValid {
		t.Error("zero IsValid should be false")
	}
}

func TestFileSignature_ZeroValues(t *testing.T) {
	var fs FileSignature
	if fs.Signers != nil {
		t.Errorf("zero Signers should be nil, got %v", fs.Signers)
	}
	if fs.SigningTime != "" {
		t.Errorf("zero SigningTime should be empty, got %q", fs.SigningTime)
	}
}

func TestVerifyFileSignatures_ConsistentWithVerifyFileSignature(t *testing.T) {
	// For a single-signed file, both functions should agree on CNs.
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")

	oldInfo, err := VerifyFileSignature(path)
	if err != nil {
		t.Fatalf("VerifyFileSignature(%q) failed: %v", path, err)
	}
	if oldInfo.Status != StatusValid {
		t.Fatalf("VerifyFileSignature returned status=%v, want StatusValid", oldInfo.Status)
	}

	fsig, err := VerifyFileSignatures(path)
	if err != nil {
		t.Fatalf("VerifyFileSignatures(%q) failed: %v", path, err)
	}
	if len(fsig.Signers) == 0 {
		t.Fatal("VerifyFileSignatures returned empty Signers")
	}

	s := fsig.Signers[0]
	if s.SubjectCN != oldInfo.SubjectCN {
		t.Errorf("SubjectCN mismatch: old=%q new=%q", oldInfo.SubjectCN, s.SubjectCN)
	}
	if s.SubjectO != oldInfo.SubjectO {
		t.Errorf("SubjectO mismatch: old=%q new=%q", oldInfo.SubjectO, s.SubjectO)
	}
	if s.IssuerCN != oldInfo.IssuerCN {
		t.Errorf("IssuerCN mismatch: old=%q new=%q", oldInfo.IssuerCN, s.IssuerCN)
	}
	if s.IssuerO != oldInfo.IssuerO {
		t.Errorf("IssuerO mismatch: old=%q new=%q", oldInfo.IssuerO, s.IssuerO)
	}
}
