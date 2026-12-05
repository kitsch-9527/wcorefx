//go:build windows

package usb

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestEnumDevices(t *testing.T) {
	devices, err := EnumDevices()
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		t.Skip("no USB device has been connected to this machine")
	}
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
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		t.Skip("no USB storage device has been connected to this machine")
	}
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
