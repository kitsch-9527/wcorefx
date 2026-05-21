//go:build windows

package usb

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Device represents a USB device entry from the registry.
type Device struct {
	HardwareID    string   `json:"hardware_id"`
	CompatibleIDs []string `json:"compatible_ids,omitempty"`
	Service       string   `json:"service,omitempty"`
	ClassGUID     string   `json:"class_guid,omitempty"`
	DriverDate    string   `json:"driver_date,omitempty"`
	DriverVersion string   `json:"driver_version,omitempty"`
}

// Storage represents a USB storage device entry from the registry.
type Storage struct {
	Serial        string `json:"serial"`
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	Version       string `json:"version"`
	ParentPrefix  string `json:"parent_prefix,omitempty"`
	FirstInserted string `json:"first_inserted,omitempty"`
	LastRemoved   string `json:"last_removed,omitempty"`
}

const (
	usbEnumPath   = `SYSTEM\CurrentControlSet\Enum\USB`
	usbStorPath   = `SYSTEM\CurrentControlSet\Enum\USBSTOR`
)

// EnumDevices enumerates all USB devices from the registry.
func EnumDevices() ([]Device, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, usbEnumPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open USB enum key: %w", err)
	}
	defer key.Close()

	hwIDs, err := key.ReadSubKeyNames(0)
	if err != nil {
		return nil, fmt.Errorf("read USB hardware ID subkeys: %w", err)
	}

	var devices []Device
	for _, hwID := range hwIDs {
		hwKey, err := registry.OpenKey(key, hwID, registry.READ)
		if err != nil {
			continue
		}

		instances, err := hwKey.ReadSubKeyNames(0)
		hwKey.Close()
		if err != nil {
			continue
		}

		for _, instance := range instances {
			// Handle multifunction devices with intermediate subkeys (e.g. MI_00)
			instKey, subKeys, err := openDeepestInstanceKey(hwID, instance)
			if err != nil {
				continue
			}

			d := Device{
				HardwareID: hwID,
			}

			if service, _, err := instKey.GetStringValue("Service"); err == nil {
				d.Service = service
			}
			if classGUID, _, err := instKey.GetStringValue("ClassGUID"); err == nil {
				d.ClassGUID = classGUID
			}
			if compatIDs, _, err := instKey.GetStringsValue("CompatibleIDs"); err == nil {
				d.CompatibleIDs = compatIDs
			}

			// Open Driver subkey for driver date and version
			drvKey, err := registry.OpenKey(instKey, "Driver", registry.READ)
			if err == nil {
				if drvDate, _, err := drvKey.GetStringValue("DriverDate"); err == nil {
					d.DriverDate = drvDate
				}
				if drvVersion, _, err := drvKey.GetStringValue("DriverVersion"); err == nil {
					d.DriverVersion = drvVersion
				}
				drvKey.Close()
			}

			instKey.Close()
			_ = subKeys
			devices = append(devices, d)
		}
	}

	return devices, nil
}

// openDeepestInstanceKey navigates through intermediate subkeys (like MI_00)
// to find the actual instance key, and returns all intermediate subkey names
// encountered along the path.
func openDeepestInstanceKey(hwID, firstSubKey string) (registry.Key, []string, error) {
	path := usbEnumPath + `\` + hwID + `\` + firstSubKey
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
	if err != nil {
		return 0, nil, err
	}

	var subKeys []string
	subKeys = append(subKeys, firstSubKey)

	// Check if this key has subkeys of its own (multifunction device pattern)
	for {
		kids, err := key.ReadSubKeyNames(0)
		if err != nil || len(kids) == 0 {
			break
		}
		// Take the first subkey and recurse
		childName := kids[0]
		childKey, err := registry.OpenKey(key, childName, registry.READ)
		if err != nil {
			break
		}
		key.Close()
		key = childKey
		subKeys = append(subKeys, childName)
	}

	return key, subKeys, nil
}

// EnumStorage enumerates USB storage devices from the registry.
func EnumStorage() ([]Storage, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, usbStorPath, registry.READ)
	if err != nil {
		return nil, fmt.Errorf("open USBSTOR enum key: %w", err)
	}
	defer key.Close()

	deviceIDs, err := key.ReadSubKeyNames(0)
	if err != nil {
		return nil, fmt.Errorf("read USBSTOR device ID subkeys: %w", err)
	}

	var storage []Storage
	for _, deviceID := range deviceIDs {
		deviceKey, err := registry.OpenKey(key, deviceID, registry.READ)
		if err != nil {
			continue
		}

		instances, err := deviceKey.ReadSubKeyNames(0)
		deviceKey.Close()
		if err != nil || len(instances) == 0 {
			continue
		}

		// Use the first instance for device details
		firstInstance := instances[0]
		instKey, err := registry.OpenKey(registry.LOCAL_MACHINE,
			usbStorPath+`\`+deviceID+`\`+firstInstance, registry.READ)
		if err != nil {
			continue
		}

		s := Storage{
			Serial:       firstInstance,
			ParentPrefix: deviceID,
			Vendor:       extractUSBSTORField(deviceID, "Ven_"),
			Product:      extractUSBSTORField(deviceID, "Prod_"),
			Version:      extractUSBSTORField(deviceID, "Rev_"),
		}

		// Fall back to FriendlyName/Mfg registry values if key-name parsing
		// did not yield results.
		if s.Vendor == "" || s.Product == "" {
			if friendlyName, _, err := instKey.GetStringValue("FriendlyName"); err == nil {
				if s.Vendor == "" {
					s.Vendor = parseVendorFromFriendlyName(friendlyName)
				}
				if s.Product == "" {
					s.Product = friendlyName
				}
			}
		}
		if s.Vendor == "" {
			if mfg, _, err := instKey.GetStringValue("Mfg"); err == nil {
				s.Vendor = mfg
			}
		}

		instKey.Close()
		storage = append(storage, s)
	}

	return storage, nil
}

// extractUSBSTORField extracts a field value from a USBSTOR device ID key name.
// Key name format: Disk&Ven_Vendor&Prod_Product&Rev_Revision
func extractUSBSTORField(keyName, prefix string) string {
	parts := strings.Split(keyName, "&")
	for _, part := range parts {
		if strings.HasPrefix(part, prefix) {
			return strings.TrimPrefix(part, prefix)
		}
	}
	return ""
}

// parseVendorFromFriendlyName attempts to extract the vendor name from a
// FriendlyName string by taking the first space-delimited token.
func parseVendorFromFriendlyName(friendlyName string) string {
	idx := strings.IndexAny(friendlyName, " ")
	if idx > 0 {
		return friendlyName[:idx]
	}
	return friendlyName
}
