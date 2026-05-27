//go:build windows

package ps

// Severity represents the severity level of a detected anomaly.
type Severity int

const (
	SevInfo     Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "info"
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// HookInfo describes a detected inline hook on a function entry point.
type HookInfo struct {
	ProcessID     uint32
	ModuleName    string
	FunctionName  string
	FunctionAddr  uintptr
	HookType      string
	HookTarget    uintptr
	OriginalBytes []byte
	CurrentBytes  []byte
	Severity      Severity
}

// ShellcodeInfo describes a detected executable memory region not backed by a loaded module.
type ShellcodeInfo struct {
	ProcessID   uint32
	BaseAddress uintptr
	RegionSize  uintptr
	Protect     uint32
	Type        uint32
	Entropy     float64
	Reason      string
	Severity    Severity
}

// PermissionIssue describes a detected memory permission anomaly.
type PermissionIssue struct {
	ProcessID        uint32
	BaseAddress      uintptr
	RegionSize       uintptr
	ExpectedProtect  uint32
	ActualProtect    uint32
	IssueType        string
	Severity         Severity
}

// ScannerOption configures a ProcessScanner.
type ScannerOption func(*ProcessScanner)

// WithIATCheck enables IAT hook detection in addition to inline hook detection.
// IAT detection is more expensive as it requires per-module PE parsing and
// per-import function pointer comparison.
func WithIATCheck() ScannerOption {
	return func(s *ProcessScanner) { s.checkIAT = true }
}

// ProcessScanner scans a target process for memory anomalies.
// This is a forward-declared stub; the full definition will be added in a later task.
type ProcessScanner struct {
	checkIAT bool
}
