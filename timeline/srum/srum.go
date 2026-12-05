//go:build windows

// Package srum parses the System Resource Usage Monitor (SRUM) database
// (SRUDB.dat). SRUM records network, energy, and application usage per process.
//
// SRUM was introduced in Windows 8. The package does not include an ESE
// database parser yet, so Parse reports ErrUnsupported.
package srum

import (
	"errors"
	"fmt"
	"time"
)

// ErrUnsupported reports that the package cannot parse the SRUM database.
// Parse always reports it until an ESE parser exists.
var ErrUnsupported = errors.New("parsing the SRUM database is not implemented")

// NetworkUsage represents a single SRUM network usage record.
type NetworkUsage struct {
	AppID         string    `json:"app_id"`
	InterfaceGUID string    `json:"interface_guid"`
	BytesSent     uint64    `json:"bytes_sent"`
	BytesReceived uint64    `json:"bytes_received"`
	Timestamp     time.Time `json:"timestamp"`
}

// EnergyUsage represents a single SRUM energy usage record.
type EnergyUsage struct {
	AppID     string    `json:"app_id"`
	Energy    uint64    `json:"energy"`
	Timestamp time.Time `json:"timestamp"`
}

// AppUsage represents a single SRUM application usage record.
type AppUsage struct {
	AppID      string    `json:"app_id"`
	UserID     string    `json:"user_id"`
	Foreground uint64    `json:"foreground"`
	Background uint64    `json:"background"`
	Timestamp  time.Time `json:"timestamp"`
}

// DB holds collections of SRUM usage records parsed from SRUDB.dat.
type DB struct {
	NetworkUsages []NetworkUsage `json:"network_usages,omitempty"`
	EnergyUsages  []EnergyUsage  `json:"energy_usages,omitempty"`
	AppUsages     []AppUsage     `json:"app_usages,omitempty"`
}

// Parse attempts to parse the SRUDB.dat ESE database at dbPath.
// Full parsing requires an ESE database engine, which the package does not
// have; it reports ErrUnsupported.
func Parse(dbPath string) (*DB, error) {
	return nil, fmt.Errorf("parse %s: %w", dbPath, ErrUnsupported)
}
