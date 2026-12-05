//go:build windows

package security

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestFormatSIDAttributes(t *testing.T) {
	tests := []struct {
		name     string
		label    string
		attr     uint32
		expected string
	}{
		{
			name:     "no flags",
			label:    "test",
			attr:     0,
			expected: "g:[       ]",
		},
		{
			name:     "mandatory",
			label:    "test",
			attr:     windows.SE_GROUP_MANDATORY,
			expected: "g:[M      ]",
		},
		{
			name:     "enabled by default + enabled",
			label:    "test",
			attr:     windows.SE_GROUP_ENABLED_BY_DEFAULT | windows.SE_GROUP_ENABLED,
			expected: "g:[ DE    ]",
		},
		{
			name:     "owner",
			label:    "test",
			attr:     windows.SE_GROUP_OWNER,
			expected: "g:[   O   ]",
		},
		{
			name:     "deny only",
			label:    "test",
			attr:     windows.SE_GROUP_USE_FOR_DENY_ONLY,
			expected: "g:[    U  ]",
		},
		{
			name:     "logon id",
			label:    "test",
			attr:     windows.SE_GROUP_LOGON_ID,
			expected: "g:[     L ]",
		},
		{
			name:     "resource",
			label:    "test",
			attr:     windows.SE_GROUP_RESOURCE,
			expected: "g:[      R]",
		},
		{
			name:     "all flags",
			label:    "test",
			attr:     windows.SE_GROUP_MANDATORY | windows.SE_GROUP_ENABLED_BY_DEFAULT | windows.SE_GROUP_ENABLED | windows.SE_GROUP_OWNER | windows.SE_GROUP_USE_FOR_DENY_ONLY | windows.SE_GROUP_LOGON_ID | windows.SE_GROUP_RESOURCE,
			expected: "g:[MDEOULR]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FormatSIDAttributes(tt.label, tt.attr)
			if result != tt.expected {
				t.Errorf("FormatSIDAttributes(%q, 0x%x) = %q, want %q", tt.label, tt.attr, result, tt.expected)
			}
		})
	}
}

func TestFormatPrivilegeStatus(t *testing.T) {
	tests := []struct {
		name     string
		attr     PrivilegeAttributes
		expected string
	}{
		{
			name:     "no flags",
			attr:     0,
			expected: "P:[    ]",
		},
		{
			name:     "enabled by default",
			attr:     PrivilegeAttributes(windows.SE_PRIVILEGE_ENABLED_BY_DEFAULT),
			expected: "P:[D   ]",
		},
		{
			name:     "enabled",
			attr:     PrivilegeAttributes(windows.SE_PRIVILEGE_ENABLED),
			expected: "P:[ E  ]",
		},
		{
			name:     "removed",
			attr:     PrivilegeAttributes(windows.SE_PRIVILEGE_REMOVED),
			expected: "P:[  R ]",
		},
		{
			name:     "used for access",
			attr:     PrivilegeAttributes(windows.SE_PRIVILEGE_USED_FOR_ACCESS),
			expected: "P:[   A]",
		},
		{
			name:     "enabled by default + enabled",
			attr:     AttribEnabledByDefault | AttribEnabled,
			expected: "P:[DE  ]",
		},
		{
			name:     "all flags",
			attr:     AttribEnabledByDefault | AttribEnabled | AttribRemoved | AttribUsedForAccess,
			expected: "P:[DERA]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FormatPrivilegeStatus(tt.attr)
			if result != tt.expected {
				t.Errorf("FormatPrivilegeStatus(%d) = %q, want %q", tt.attr, result, tt.expected)
			}
		})
	}
}

func TestPrivilegeAttributes(t *testing.T) {
	t.Run("String", func(t *testing.T) {
		if AttribEnabledByDefault.String() != "P:[D   ]" {
			t.Errorf("unexpected: %s", AttribEnabledByDefault)
		}
		if AttribEnabled.String() != "P:[ E  ]" {
			t.Errorf("unexpected: %s", AttribEnabled)
		}
		if AttribRemoved.String() != "P:[  R ]" {
			t.Errorf("unexpected: %s", AttribRemoved)
		}
		if AttribUsedForAccess.String() != "P:[   A]" {
			t.Errorf("unexpected: %s", AttribUsedForAccess)
		}
	})

	t.Run("String_zero", func(t *testing.T) {
		var a PrivilegeAttributes
		if a.String() != "P:[    ]" {
			t.Errorf("zero value should be P:[    ], got %s", a)
		}
	})

	t.Run("String_all", func(t *testing.T) {
		all := AttribEnabledByDefault | AttribEnabled | AttribRemoved | AttribUsedForAccess
		if all.String() != "P:[DERA]" {
			t.Errorf("all flags: %s", all)
		}
	})

	t.Run("String_unknown_bits", func(t *testing.T) {
		// 高 28 位中有未知标志位，String() 应忽略它们，只渲染已知位
		a := PrivilegeAttributes(0xF0 | 0x80000000) // 未知位 + AttribUsedForAccess
		if a.String() != "P:[   A]" {
			t.Errorf("unknown bits should be ignored, got %s", a)
		}
	})

	t.Run("IsEnabled", func(t *testing.T) {
		if !AttribEnabled.IsEnabled() {
			t.Error("AttribEnabled.IsEnabled() should be true")
		}
		if AttribRemoved.IsEnabled() {
			t.Error("AttribRemoved.IsEnabled() should be false")
		}
		if !(AttribEnabledByDefault | AttribEnabled).IsEnabled() {
			t.Error("composite.IsEnabled() should be true")
		}
		// zero value
		var a PrivilegeAttributes
		if a.IsEnabled() {
			t.Error("zero.IsEnabled() should be false")
		}
	})

	t.Run("IsRemoved", func(t *testing.T) {
		if !AttribRemoved.IsRemoved() {
			t.Error("AttribRemoved.IsRemoved() should be true")
		}
		if AttribEnabled.IsRemoved() {
			t.Error("AttribEnabled.IsRemoved() should be false")
		}
		if !(AttribRemoved | AttribUsedForAccess).IsRemoved() {
			t.Error("composite.IsRemoved() should be true")
		}
		// zero value
		var a PrivilegeAttributes
		if a.IsRemoved() {
			t.Error("zero.IsRemoved() should be false")
		}
	})

	t.Run("IsEnabledByDefault", func(t *testing.T) {
		if !AttribEnabledByDefault.IsEnabledByDefault() {
			t.Error("AttribEnabledByDefault.IsEnabledByDefault() should be true")
		}
		if AttribEnabled.IsEnabledByDefault() {
			t.Error("AttribEnabled.IsEnabledByDefault() should be false")
		}
		if !(AttribEnabledByDefault | AttribRemoved).IsEnabledByDefault() {
			t.Error("composite.IsEnabledByDefault() should be true")
		}
		// zero value
		var a PrivilegeAttributes
		if a.IsEnabledByDefault() {
			t.Error("zero.IsEnabledByDefault() should be false")
		}
	})

	t.Run("IsUsedForAccess", func(t *testing.T) {
		if !AttribUsedForAccess.IsUsedForAccess() {
			t.Error("AttribUsedForAccess.IsUsedForAccess() should be true")
		}
		if AttribEnabled.IsUsedForAccess() {
			t.Error("AttribEnabled.IsUsedForAccess() should be false")
		}
		if !(AttribRemoved | AttribUsedForAccess).IsUsedForAccess() {
			t.Error("composite.IsUsedForAccess() should be true")
		}
		// zero value
		var a PrivilegeAttributes
		if a.IsUsedForAccess() {
			t.Error("zero.IsUsedForAccess() should be false")
		}
	})

	t.Run("ToPrivilegeAttributes", func(t *testing.T) {
		attr := ToPrivilegeAttributes(0x07)
		if attr&AttribEnabledByDefault == 0 || attr&AttribEnabled == 0 || attr&AttribRemoved == 0 {
			t.Errorf("ToPrivilegeAttributes(0x07) = %d, expected all three low bits set", attr)
		}
		if !attr.IsEnabled() || !attr.IsEnabledByDefault() || !attr.IsRemoved() {
			t.Errorf("ToPrivilegeAttributes(0x07) methods mismatch: %s", attr)
		}
	})

	t.Run("ToPrivilegeAttributes_zero", func(t *testing.T) {
		attr := ToPrivilegeAttributes(0)
		if attr.IsEnabled() || attr.IsRemoved() || attr.IsEnabledByDefault() || attr.IsUsedForAccess() {
			t.Error("ToPrivilegeAttributes(0) should have no flags set")
		}
		if attr.String() != "P:[    ]" {
			t.Errorf("ToPrivilegeAttributes(0) string mismatch: %s", attr)
		}
	})

	t.Run("ToPrivilegeAttributes_used_for_access", func(t *testing.T) {
		attr := ToPrivilegeAttributes(0x80000000)
		if !attr.IsUsedForAccess() {
			t.Error("ToPrivilegeAttributes(0x80000000).IsUsedForAccess() should be true")
		}
		if attr.IsEnabled() || attr.IsRemoved() || attr.IsEnabledByDefault() {
			t.Error("ToPrivilegeAttributes(0x80000000) should only have UsedForAccess set")
		}
	})

	t.Run("direct_conversion", func(t *testing.T) {
		a := PrivilegeAttributes(0x80000007)
		if !a.IsEnabled() || !a.IsEnabledByDefault() || !a.IsRemoved() || !a.IsUsedForAccess() {
			t.Error("PrivilegeAttributes(0x80000007) should have all four flags set")
		}
		if a.String() != "P:[DERA]" {
			t.Errorf("PrivilegeAttributes(0x80000007) string mismatch: %s", a)
		}
	})
}

func TestFormatJoinStatus(t *testing.T) {
	tests := []struct {
		name     string
		status   NETSETUP_JOIN_STATUS
		expected string
	}{
		{name: "unknown", status: NetSetupUnknownStatus, expected: "NetSetupUnknownStatus"},
		{name: "unjoined", status: NetSetupUnjoined, expected: "NetSetupUnjoined"},
		{name: "workgroup", status: NetSetupWorkgroupName, expected: "NetSetupWorkgroupName"},
		{name: "domain", status: NetSetupDomainName, expected: "NetSetupDomainName"},
		{name: "unknown value", status: NETSETUP_JOIN_STATUS(99), expected: "NETSETUP_JOIN_STATUS(99)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FormatJoinStatus(tt.status)
			if result != tt.expected {
				t.Errorf("FormatJoinStatus(%d) = %q, want %q", tt.status, result, tt.expected)
			}
		})
	}
}
