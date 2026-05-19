//go:build windows

package ps

import (
	"golang.org/x/sys/windows"
)

// --- NTDLL query class constants ---

const (
	processBasicInformation         = 0
	processWow64Information         = 26
	systemExtendedHandleInformation = 64

	fileTypeDisk  = 1
	volumeNameDos = 0
)

// --- Processor architecture constants ---

const (
	processorArchitectureIntel = 0
	processorArchitectureArm   = 5
	processorArchitectureArm64 = 12
	processorArchitectureIa64  = 6
	processorArchitectureAmd64 = 9
)

const maxPath = 260

// --- Priority class constants ---

const (
	aboveNormalPriorityClass  = 0x00008000
	belowNormalPriorityClass  = 0x00004000
	highPriorityClass         = 0x00000080
	idlePriorityClass         = 0x00000040
	normalPriorityClass       = 0x00000020
	realtimePriorityClass     = 0x00000100
)

var priorityClassMap = map[uintptr]int32{
	aboveNormalPriorityClass: 10,
	belowNormalPriorityClass: 6,
	highPriorityClass:        13,
	idlePriorityClass:        4,
	normalPriorityClass:      8,
	realtimePriorityClass:    24,
}

// --- SYSTEM_INFO (kernel32 GetNativeSystemInfo) ---

type systemInfo struct {
	wProcessorArchitecture      uint16
	wReserved                   uint16
	dwPageSize                  uint32
	lpMinimumApplicationAddress uintptr
	lpMaximumApplicationAddress uintptr
	dwActiveProcessorMask       uintptr
	dwNumberOfProcessors        uint32
	dwProcessorType             uint32
	dwAllocationGranularity     uint32
	wProcessorLevel             uint16
	wProcessorRevision          uint16
}

// --- NTDLL object types ---

type objectInformationClass int32

const (
	objectBasicInformation objectInformationClass = 0
	objectNameInformation  objectInformationClass = 1
	objectTypeInformation  objectInformationClass = 2
)

type unicodeString struct {
	Length    uint16
	MaxLength uint16
	Buffer    *uint16
}

type publicObjectTypeInformation struct {
	TypeName struct {
		Length    uint16
		MaxLength uint16
		Buffer    *uint16
	}
	_ [22]byte
}

// --- NTDLL handle enumeration types ---

type systemHandleTableEntryEx struct {
	Object                uint64
	UniqueProcessId       uint64
	HandleValue           uint64
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

type systemHandleInformationEx struct {
	NumberOfHandles uint64
	Reserved        uint64
	Handles         [1]systemHandleTableEntryEx
}

// --- 32-bit PEB structs ---

type processBasicInformation32 struct {
	Reserved1       uint32
	PebBaseAddress  uint32
	Reserved2       uint32
	Reserved3       uint32
	UniqueProcessId uint32
	Reserved4       uint32
}

type processEnvironmentBlock32 struct {
	Reserved1         [2]uint8
	BeingDebugged     uint8
	Reserved2         uint8
	Reserved3         [2]uint32
	Ldr               uint32
	ProcessParameters uint32
}

type rtlUserProcessParameters32 struct {
	Reserved1                      [16]uint8
	ConsoleHandle                  uint32
	ConsoleFlags                   uint32
	StdInputHandle                 uint32
	StdOutputHandle                uint32
	StdErrorHandle                 uint32
	CurrentDirectoryPathNameLength uint16
	_                              uint16
	CurrentDirectoryPathAddress    uint32
	CurrentDirectoryHandle         uint32
	DllPathNameLength              uint16
	_                              uint16
	DllPathAddress                 uint32
	ImagePathNameLength            uint16
	_                              uint16
	ImagePathAddress               uint32
	CommandLineLength              uint16
	_                              uint16
	CommandLineAddress             uint32
	EnvironmentAddress             uint32
}

// --- 64-bit PEB structs ---

type processBasicInformation64 struct {
	Reserved1       uint64
	PebBaseAddress  uint64
	Reserved2       uint64
	Reserved3       uint64
	UniqueProcessId uint64
	Reserved4       uint64
}

type processEnvironmentBlock64 struct {
	Reserved1         [2]uint8
	BeingDebugged     uint8
	Reserved2         uint8
	_                 [4]uint8
	Reserved3         [2]uint64
	Ldr               uint64
	ProcessParameters uint64
}

type rtlUserProcessParameters64 struct {
	Reserved1                      [16]uint8
	ConsoleHandle                  uint64
	ConsoleFlags                   uint64
	StdInputHandle                 uint64
	StdOutputHandle                uint64
	StdErrorHandle                 uint64
	CurrentDirectoryPathNameLength uint16
	_                              uint16
	_                              uint32
	CurrentDirectoryPathAddress    uint64
	CurrentDirectoryHandle         uint64
	DllPathNameLength              uint16
	_                              uint16
	_                              uint32
	DllPathAddress                 uint64
	ImagePathNameLength            uint16
	_                              uint16
	_                              uint32
	ImagePathAddress               uint64
	CommandLineLength              uint16
	_                              uint16
	_                              uint32
	CommandLineAddress             uint64
	EnvironmentAddress             uint64
}

// --- PSAPI process memory counters ---

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// --- Public process types ---

// ProcessTimes holds timing information for a process.
type ProcessTimes struct {
	CreationTime windows.Filetime
	ExitTime     windows.Filetime
	KernelTime   windows.Filetime
	UserTime     windows.Filetime
}

// ProcessCPUTimes holds CPU timing information for a process.
type ProcessCPUTimes struct {
	CreateTime windows.Filetime
	ExitTime   windows.Filetime
	KernelTime windows.Filetime
	UserTime   windows.Filetime
}

// ProcessIOCounters holds I/O accounting information for a process.
type ProcessIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

// ModuleInfo holds information about a loaded module.
type ModuleInfo struct {
	Base windows.Handle
	Size uint32
	Path string
	Name string
}

// ThreadInfo holds information about a thread.
type ThreadInfo struct {
	ID       uint32
	OwnerPID uint32
	BasePri  int32
}

// OpenFileStat represents an open file for a process.
type OpenFileStat struct {
	Path string
	FD   uint64
}

// WindowInfo holds information about a top-level window.
type WindowInfo struct {
	HWND      uintptr
	Title     string
	ClassName string
	Visible   bool
}
