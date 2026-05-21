//go:build windows

package usb

import "testing"

func TestEnumDevices(t *testing.T) {
	devices, err := EnumDevices()
	if err != nil {
		t.Fatalf("EnumDevices() error = %v", err)
	}
	t.Logf("Found %d USB devices", len(devices))
	for _, d := range devices {
		if d.HardwareID == "" {
			t.Error("EnumDevices: device with empty HardwareID")
		}
	}
}

func TestEnumStorage(t *testing.T) {
	storage, err := EnumStorage()
	if err != nil {
		t.Fatalf("EnumStorage() error = %v", err)
	}
	t.Logf("Found %d USB storage devices", len(storage))
	for _, s := range storage {
		if s.Serial == "" {
			t.Error("EnumStorage: device with empty Serial")
		}
	}
}
