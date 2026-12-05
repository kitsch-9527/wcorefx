//go:build windows

package sysinfo

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// openRegistryKey opens the key path below HKEY_LOCAL_MACHINE for reading.
func openRegistryKey(path string) (registry.Key, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, fmt.Errorf("open registry key %s: %w", path, err)
	}
	return key, nil
}

// registryString returns the string value name of key, with references to
// environment variables expanded.
func registryString(key registry.Key, name string) (string, error) {
	value, _, err := key.GetStringValue(name)
	if err != nil {
		return "", fmt.Errorf("read value %s: %w", name, err)
	}
	return registry.ExpandString(value)
}

// optionalRegistryString returns the string value name of key, or the empty
// string when the value is absent or has another type.
func optionalRegistryString(key registry.Key, name string) string {
	value, err := registryString(key, name)
	if err != nil {
		return ""
	}
	return value
}
