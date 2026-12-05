//go:build windows

package network

import (
	"strings"
	"testing"
)

func TestMiniports(t *testing.T) {
	drivers, err := Miniports()
	if err != nil {
		t.Fatalf("Miniports() failed: %v", err)
	}
	if len(drivers) == 0 {
		t.Fatal("Miniports() returned empty list")
	}
	for _, d := range drivers {
		t.Logf("  %s (Service=%s)", d.DisplayName, d.ServiceName)
		break
	}
}

func TestProtocols(t *testing.T) {
	drivers, err := Protocols()
	if err != nil {
		t.Fatalf("Protocols() failed: %v", err)
	}
	if len(drivers) == 0 {
		t.Fatal("Protocols() returned empty list")
	}
	foundTCPIP := false
	for _, d := range drivers {
		t.Logf("  %s (Service=%s, Bindings=%d)", d.DisplayName, d.ServiceName, len(d.Bindings))
		if strings.Contains(strings.ToUpper(d.DisplayName), "TCP/IP") ||
			strings.EqualFold(d.ServiceName, "tcpip") {
			foundTCPIP = true
		}
	}
	if !foundTCPIP {
		t.Log("TCP/IP protocol not found in protocols list")
	}
}

func TestNDISDrivers(t *testing.T) {
	drivers, err := NDISDrivers()
	if err != nil {
		t.Fatalf("NDISDrivers() failed: %v", err)
	}
	if len(drivers) == 0 {
		t.Fatal("NDISDrivers() returned empty list")
	}
	t.Logf("Found %d NDIS drivers", len(drivers))
	for _, d := range drivers {
		t.Logf("  %s (Type=%d, Service=%s)", d.DisplayName, d.Type, d.ServiceName)
	}
}
