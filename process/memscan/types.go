//go:build windows

package memscan

import "github.com/kitsch-9527/wcorefx/process"

// Severity rates how much a finding calls for a look.
type Severity int

const (
	// SeverityInfo is worth knowing and is not a sign of trouble.
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String returns the name of the severity.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	}
	return "unknown"
}

// HookType says how a function is redirected.
type HookType string

const (
	// HookJump and HookCall are a jump and a call at the entry of a
	// function that lead to another address.
	HookJump HookType = "jump"
	HookCall HookType = "call"
	// HookJumpIndirect is a jump through a pointer at the entry of a
	// function.
	HookJumpIndirect HookType = "indirect jump"
	// HookPushReturn is a return to an address that the entry pushes.
	HookPushReturn HookType = "push return"
	// HookMoveJump moves an address into a register and jumps there.
	HookMoveJump HookType = "move jump"
	// HookHotPatch is a patch in the space that Windows keeps at the entry
	// of a function for a hot patch.
	HookHotPatch HookType = "hot patch"
	// HookImport is an import entry that leads outside every module.
	HookImport HookType = "import"
)

// Hook is a function of the process that leads somewhere else than into the
// module that declares it.
type Hook struct {
	// Module is the module that declares the function, and Function is
	// its name, or its ordinal for a function that one imports by
	// ordinal.
	Module   string
	Function string
	// Address is the entry of the function, or the import entry for a
	// hook of type HookImport. Addresses are those of the process, which
	// has 64 bits under a 32-bit scanner too.
	Address uint64
	// Type says how the function is redirected, and Target where it
	// leads.
	Type   HookType
	Target uint64
	// Bytes are the instructions at the entry of the function, up to 20.
	// They are nil for a hook of type HookImport.
	Bytes    []byte
	Severity Severity
}

// ShellcodeReason says why executable memory stands out.
type ShellcodeReason string

const (
	// ShellcodePrivate is memory that the process allocated itself.
	ShellcodePrivate ShellcodeReason = "private"
	// ShellcodeMapped is a view of a file that is not a module.
	ShellcodeMapped ShellcodeReason = "mapped"
	// ShellcodeHighEntropy is memory whose content looks packed or
	// encrypted.
	ShellcodeHighEntropy ShellcodeReason = "high entropy"
	// ShellcodeOther is memory of a type that this package does not
	// know.
	ShellcodeOther ShellcodeReason = "other"
)

// Shellcode is executable memory that belongs to no module of the process.
// It is where injected code lives.
type Shellcode struct {
	// Address and Size locate the memory region.
	Address uintptr
	Size    uintptr
	// Protect is the protection of the region and Type the type of the
	// memory region.
	Protect process.Protect
	Type    process.MemoryType
	// Entropy is the Shannon entropy of the first 4096 bytes of the
	// region in bits per byte. It is zero when the memory cannot be
	// read.
	Entropy float64
	// Reason says why the region stands out.
	Reason   ShellcodeReason
	Severity Severity
}

// IssueType says how the protection of a memory region stands out.
type IssueType string

const (
	// IssueWritableExecutable is memory that the process can change and
	// run.
	IssueWritableExecutable IssueType = "writable and executable"
	// IssueExecuteAdded is memory that became executable after it was
	// allocated.
	IssueExecuteAdded IssueType = "execute added"
)

// PermissionIssue is a memory region whose protection stands out.
type PermissionIssue struct {
	// Address and Size locate the memory region.
	Address uintptr
	Size    uintptr
	// Protect is the protection of the region, and AllocationProtect
	// the protection that it had when it was allocated.
	Protect           process.Protect
	AllocationProtect process.Protect
	// Type says how the protection stands out.
	Type     IssueType
	Severity Severity
}
