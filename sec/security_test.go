//go:build windows

package sec

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

const changeNotifyName = "SeChangeNotifyPrivilege"

func TestIsAdmin(t *testing.T) {
	admin, err := IsAdmin()
	if err != nil {
		t.Fatalf("IsAdmin failed: %v", err)
	}
	t.Logf("IsAdmin = %v", admin)
}

func TestEnableDisableDebugPrivilege(t *testing.T) {
	// API-based path (AdjustTokenPrivileges)
	result := EnableDebugPrivilege(false)
	t.Logf("EnableDebugPrivilege(api) = %v", result)

	result = DisableDebugPrivilege(false)
	t.Logf("DisableDebugPrivilege(api) = %v", result)

	// Native path (RtlAdjustPrivilege)
	result = EnableDebugPrivilege(true)
	t.Logf("EnableDebugPrivilege(native) = %v", result)

	result = DisableDebugPrivilege(true)
	t.Logf("DisableDebugPrivilege(native) = %v", result)
}

func TestLookupSIDAccount(t *testing.T) {
	ntAuthority := windows.SECURITY_NT_AUTHORITY
	var adminGroup *windows.SID
	err := windows.AllocateAndInitializeSid(&ntAuthority, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &adminGroup)
	if err != nil {
		t.Fatalf("AllocateAndInitializeSid failed: %v", err)
	}
	defer windows.FreeSid(adminGroup)

	domain, name, err := LookupSIDAccount(adminGroup)
	if err != nil {
		t.Fatalf("LookupSIDAccount failed: %v", err)
	}
	t.Logf("Admin SID -> domain=%q name=%q", domain, name)
	if domain == "" && name == "" {
		t.Error("LookupSIDAccount returned empty domain and name")
	}
}

func TestVerifyFileSignature(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("Cannot determine executable path: %v", err)
	}

	err = VerifyFileSignature(exe)
	if err != nil {
		// The test binary may or may not be signed; log the result but
		// don't fail.
		t.Logf("VerifyFileSignature(%q) = %v (expected if unsigned)", exe, err)
	} else {
		t.Logf("VerifyFileSignature(%q) passed", exe)
	}
}

func TestTokenElevation(t *testing.T) {
	_, err := TokenElevation(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("TokenElevation failed: %v", err)
	}
}

func TestGetProcessPrivileges(t *testing.T) {
	token := windows.GetCurrentProcessToken()
	list, err := GetProcessPrivileges(token)
	if err != nil {
		t.Fatalf("GetProcessPrivileges failed: %v", err)
	}
	if list == nil {
		t.Fatal("GetProcessPrivileges returned nil")
	}
	if int(list.Count) != len(list.Privileges) {
		t.Errorf("Count=%d != len(Privileges)=%d", list.Count, len(list.Privileges))
	}
	if list.Count == 0 {
		t.Error("expected at least one privilege")
	}

	var foundChangeNotify bool
	for _, p := range list.Privileges {
		if p.Name == "" {
			t.Error("privilege with empty name")
		}
		if p.Attributes.String() == "" {
			t.Errorf("privilege %q has empty attributes", p.Name)
		}
		if p.Name == changeNotifyName {
			foundChangeNotify = true
			if !p.Attributes.IsEnabledByDefault() {
				t.Errorf("%s should be enabled by default", changeNotifyName)
			}
			if !p.Attributes.IsEnabled() {
				t.Errorf("%s should be enabled", changeNotifyName)
			}
		}
	}
	if !foundChangeNotify {
		t.Errorf("%s not found (expected in every process)", changeNotifyName)
	}
}

func TestGetProcessPrivileges_InvalidToken(t *testing.T) {
	var closedToken windows.Token = windows.Token(^uintptr(0))
	_, err := GetProcessPrivileges(closedToken)
	if err == nil {
		t.Fatal("GetProcessPrivileges with invalid token should return error")
	}
}

func TestGetProcessPrivilegesByHandle_InvalidHandle(t *testing.T) {
	_, err := GetProcessPrivilegesByHandle(windows.Handle(0))
	if err == nil {
		t.Fatal("GetProcessPrivilegesByHandle with NULL handle should return error")
	}
}

func TestGetProcessPrivileges_BothPathsMatch(t *testing.T) {
	// token path 和 handle path 对当前进程应返回一致结果
	token := windows.GetCurrentProcessToken()
	tokenList, err := GetProcessPrivileges(token)
	if err != nil {
		t.Fatalf("GetProcessPrivileges failed: %v", err)
	}

	handleList, err := GetProcessPrivilegesByHandle(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("GetProcessPrivilegesByHandle failed: %v", err)
	}

	if tokenList.Count != handleList.Count {
		t.Errorf("Count mismatch: token=%d handle=%d", tokenList.Count, handleList.Count)
	}
	if len(tokenList.Privileges) != len(handleList.Privileges) {
		t.Errorf("len mismatch: token=%d handle=%d", len(tokenList.Privileges), len(handleList.Privileges))
	}

	// 比较每个权限条目
	for i := range tokenList.Privileges {
		tp := tokenList.Privileges[i]
		hp := handleList.Privileges[i]
		if tp.Name != hp.Name {
			t.Errorf("privilege[%d] name mismatch: token=%q handle=%q", i, tp.Name, hp.Name)
		}
		if tp.Attributes != hp.Attributes {
			t.Errorf("privilege[%d] %s attribute mismatch: token=%s handle=%s", i, tp.Name, tp.Attributes, hp.Attributes)
		}
	}
}

func TestGetProcessPrivileges_AttributesTypesMatch(t *testing.T) {
	// 验证 Attributes 的类型转换和原始 uint32 值的一致性
	token := windows.GetCurrentProcessToken()
	list, err := GetProcessPrivileges(token)
	if err != nil {
		t.Fatalf("GetProcessPrivileges failed: %v", err)
	}

	for _, p := range list.Privileges {
		// 获取原始 uint32 属性值
		raw := uint32(p.Attributes)
		// 通过 ToPrivilegeAttributes 转换后应一致
		reparsed := ToPrivilegeAttributes(raw)
		if p.Attributes != reparsed {
			t.Errorf("privilege %q: round-trip conversion failed: %v != %v", p.Name, p.Attributes, reparsed)
		}
		// String() 应与 FormatPrivilegeStatus 一致
		if p.Attributes.String() != FormatPrivilegeStatus(p.Attributes) {
			t.Errorf("privilege %q: String() != FormatPrivilegeStatus(): %s vs %s",
				p.Name, p.Attributes, FormatPrivilegeStatus(p.Attributes))
		}
	}
}

func TestPrivilegeList_Zero(t *testing.T) {
	var list PrivilegeList
	if list.Count != 0 {
		t.Errorf("zero Count should be 0, got %d", list.Count)
	}
	if list.Privileges != nil {
		t.Errorf("zero Privileges should be nil, got %v", list.Privileges)
	}
}

func TestSIDAccount_Zero(t *testing.T) {
	var a SIDAccount
	if a.Name != "" {
		t.Errorf("zero Name should be empty, got %q", a.Name)
	}
	if a.Attributes != "" {
		t.Errorf("zero Attributes should be empty, got %q", a.Attributes)
	}
}

func TestSIDAccount_Values(t *testing.T) {
	a := SIDAccount{
		Attributes: "g:[M DE   ]",
		Name:       "BUILTIN/Administrators",
	}
	if a.Attributes != "g:[M DE   ]" {
		t.Errorf("Attributes mismatch: %q", a.Attributes)
	}
	if a.Name != "BUILTIN/Administrators" {
		t.Errorf("Name mismatch: %q", a.Name)
	}
}

func TestPrivilegeDetail_Values(t *testing.T) {
	d := PrivilegeDetail{
		Attributes: AttribEnabled | AttribUsedForAccess,
		Name:       "SeDebugPrivilege",
	}
	if d.Name != "SeDebugPrivilege" {
		t.Errorf("Name mismatch: %q", d.Name)
	}
	if !d.Attributes.IsEnabled() {
		t.Error("Attributes.IsEnabled() should be true")
	}
	if !d.Attributes.IsUsedForAccess() {
		t.Error("Attributes.IsUsedForAccess() should be true")
	}
	if d.Attributes.IsRemoved() {
		t.Error("Attributes.IsRemoved() should be false")
	}
	if d.Attributes.String() != "P:[ E A]" {
		t.Errorf("Attributes.String() mismatch: %s", d.Attributes)
	}
}

func TestGetProcessPrivilegesByHandle(t *testing.T) {
	list, err := GetProcessPrivilegesByHandle(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("GetProcessPrivilegesByHandle failed: %v", err)
	}
	if list == nil {
		t.Fatal("GetProcessPrivilegesByHandle returned nil")
	}
	if int(list.Count) != len(list.Privileges) {
		t.Errorf("Count=%d != len(Privileges)=%d", list.Count, len(list.Privileges))
	}
	if list.Count == 0 {
		t.Error("expected at least one privilege")
	}
}

func TestGetDomainJoinInfo(t *testing.T) {
	info, err := GetDomainJoinInfo()
	if err != nil {
		t.Fatalf("GetDomainJoinInfo failed: %v", err)
	}
	t.Logf("Domain join info: %+v", info)
}
