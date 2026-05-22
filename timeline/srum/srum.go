//go:build windows

package srum

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// NetworkUsage represents a single SRUM network usage record.
type NetworkUsage struct {
	AppID         string           `json:"app_id"`
	InterfaceGUID string           `json:"interface_guid"`
	BytesSent     uint64           `json:"bytes_sent"`
	BytesReceived uint64           `json:"bytes_received"`
	Timestamp     windows.Filetime `json:"timestamp"`
}

// EnergyUsage represents a single SRUM energy usage record.
type EnergyUsage struct {
	AppID     string           `json:"app_id"`
	Energy    uint64           `json:"energy"`
	Timestamp windows.Filetime `json:"timestamp"`
}

// AppUsage represents a single SRUM application usage record.
type AppUsage struct {
	AppID      string           `json:"app_id"`
	UserID     string           `json:"user_id"`
	Foreground uint64           `json:"foreground"`
	Background uint64           `json:"background"`
	Timestamp  windows.Filetime `json:"timestamp"`
}

// DB holds collections of SRUM usage records parsed from SRUDB.dat.
type DB struct {
	NetworkUsages []NetworkUsage `json:"network_usages,omitempty"`
	EnergyUsages  []EnergyUsage  `json:"energy_usages,omitempty"`
	AppUsages     []AppUsage     `json:"app_usages,omitempty"`
}

// Parse attempts to parse the SRUDB.dat ESE database at dbPath.
// Full parsing requires an ESE database engine; this is a stub returning
// an informative error.
func Parse(dbPath string) (*DB, error) {
	return nil, fmt.Errorf("SRUM (SRUDB.dat) parsing requires ESE engine support")
}
