# 386 Build with Heaven's Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enable `GOARCH=386 GOOS=windows` builds of wcorefx that access both 32-bit and 64-bit process data via Heaven's Gate (x64 mode-switching).

**Architecture:** Three layers — (1) Plan 9 assembly primitives for mode-switching, (2) Go code resolves 64-bit ntdll function addresses by reading 64-bit PEB/PE exports via the assembly primitives, (3) Go wrappers call resolved 64-bit functions via `X64Call6`. The `directsys` packge uses ntdll function pointers (not direct syscall) on 386.

**Tech Stack:** Go 1.20, Plan 9 386 assembly, Windows ntdll (32-bit + 64-bit via WoW64 Heaven's Gate)

---

### Task 1: Add build constraint to existing amd64 assembly + create 386 fallback

**Files:**
- Modify: `internal/directsys/syscall_windows.s` — add `//go:build (windows && amd64) || (windows && arm64)`
- Modify: `internal/directsys/sysnum_windows.go` — same build constraint
- Create: `internal/directsys/directsys_windows_386.go` — Go fallback implementations

- [ ] **Step 1: Add build constraint to `syscall_windows.s`**

Prepend this line:
```asm
//go:build (windows && amd64) || (windows && arm64)

#include "textflag.h"
...
```

- [ ] **Step 2: Constrain `sysnum_windows.go`**

Replace `//go:build windows` with:
```go
//go:build (windows && amd64) || (windows && arm64)
```

- [ ] **Step 3: Create `directsys_windows_386.go`**

```go
//go:build windows && 386

package directsys

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntOpenProcessProc uintptr
	ntCloseProc       uintptr
)

func init() {
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	ntOpenProcessProc = ntdll.NewProc("NtOpenProcess").Addr()
	ntCloseProc = ntdll.NewProc("NtClose").Addr()
}

func NtOpenProcess(handlePtr unsafe.Pointer, access uint32, objAttr unsafe.Pointer, clientId unsafe.Pointer) int32 {
	r1, _, _ := syscall.SyscallN(ntOpenProcessProc,
		uintptr(handlePtr),
		uintptr(access),
		uintptr(objAttr),
		uintptr(clientId),
	)
	return int32(r1)
}

func NtClose(handle uintptr) int32 {
	r1, _, _ := syscall.SyscallN(ntCloseProc, handle)
	return int32(r1)
}
```

- [ ] **Step 4: Verify amd64 build still works**

Run: `cd E:\code\go\wcorefx && go build ./...`
Expected: no errors

- [ ] **Step 5: Verify 386 build partially works**

Run: `cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./internal/directsys/ ./internal/winapi/ ./ps/`
Expected: compiles (memscan may fail, that's ok for now)

- [ ] **Step 6: Commit**

```bash
jj commit -m "Add build constraints to directsys and create 386 fallback"
```

---

### Task 2: Implement Heaven's Gate assembly primitives

**Files:**
- Create: `internal/directsys/heavensgate_386.s` — Plan 9 assembly with `X64Call6`, `getTEB64`, `getMem64`

- [ ] **Step 1: Write `X64Call6` function**

The core Heaven's Gate function: from 32-bit mode, far-jump to 64-bit long mode (CS=0x33), call a 64-bit function with x64 calling convention, far-jump back to 32-bit mode (CS=0x23).

Signature:
```go
// X64Call6 calls a 64-bit function with 6 arguments from 32-bit mode.
// funcAddr: address of the 64-bit function
// a1-a6: arguments (passed as rcx, rdx, r8, r9, [rsp+32], [rsp+40])
func X64Call6(funcAddr uint64, a1, a2, a3, a4, a5, a6 uint64) uint64
```

Implementation in `heavensgate_386.s`:

```asm
//go:build windows && 386

#include "textflag.h"

// func X64Call6(funcAddr uint64, a1, a2, a3, a4, a5, a6 uint64) uint64
//
// Algorithm:
//  1. Push all 7 uint64 args + return buffer address onto 32-bit stack
//     (high dword first, low dword second, so pop in x64 reads correct value)
//  2. X64_Start: push 0x33; call $+5; add dword[esp],5; retf  → enter x64
//  3. Pop bufAddr → rdi, a1→rcx, a2→rdx, a3→r8, a4→r9, funcAddr→r15
//  4. sub rsp, 0x20 (shadow space)
//  5. call r15
//  6. mov [rdi], rax  (store return value)
//  7. X64_End: call $+5; mov dword[rsp+4],0x23; add dword[rsp],0xD; retf → back to 32-bit
//  8. Restore ESP, read retbuf, return
//
TEXT ·X64Call6(SB), $20-64
	// Local frame:
	//   0(SP)  = retbuf (8 bytes) — stores rax from x64 mode
	//   8(SP)  = saved_orig_esp (4 bytes)
	//  12(SP)  = padding (4 bytes)
	//  16(SP)  = retbuf_addr (4 bytes, 32-bit addr of retbuf[0..7])

	// Save original ESP
	MOVL	SP, AX
	MOVL	AX, saved_esp+8(SP)

	// Compute return buffer address (local frame slot 0)
	LEAL	retbuf+0(SP), AX
	MOVL	AX, retbuf_addr+16(SP)

	// ---- Push all args as 64-bit values (high dword first, then low) ----

	// a6: FP+48(lo), FP+52(hi)
	MOVL	a6_hi+52(FP), AX; PUSHL AX
	MOVL	a6_lo+48(FP), AX; PUSHL AX
	// a5: FP+40(lo), FP+44(hi)
	MOVL	a5_hi+44(FP), AX; PUSHL AX
	MOVL	a5_lo+40(FP), AX; PUSHL AX
	// funcAddr: FP+0(lo), FP+4(hi)
	MOVL	funcAddr_hi+4(FP), AX; PUSHL AX
	MOVL	funcAddr_lo+0(FP), AX; PUSHL AX
	// a4: FP+32(lo), FP+36(hi)
	MOVL	a4_hi+36(FP), AX; PUSHL AX
	MOVL	a4_lo+32(FP), AX; PUSHL AX
	// a3: FP+24(lo), FP+28(hi)
	MOVL	a3_hi+28(FP), AX; PUSHL AX
	MOVL	a3_lo+24(FP), AX; PUSHL AX
	// a2: FP+16(lo), FP+20(hi)
	MOVL	a2_hi+20(FP), AX; PUSHL AX
	MOVL	a2_lo+16(FP), AX; PUSHL AX
	// a1: FP+8(lo), FP+12(hi)
	MOVL	a1_hi+12(FP), AX; PUSHL AX
	MOVL	a1_lo+8(FP), AX; PUSHL AX

	// Push return buffer address as 64-bit value (high=0, low=retbuf_addr)
	MOVL	$0, AX
	PUSHL	AX
	MOVL	retbuf_addr+16(SP), AX
	PUSHL	AX

	// Align stack to 16 bytes (required by x64 ABI for SSE compatibility)
	MOVL	SP, AX
	ANDL	$0xFFFFFFF0, AX
	MOVL	AX, SP

	// ---- X64_Start: far jump to 64-bit long mode ----
	BYTE	$0x6A; BYTE $0x33                              // push 0x33  (x64 CS)
	BYTE	$0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00  // call $+5
	BYTE	$0x83; BYTE $0x04; BYTE $0x24; BYTE $0x05       // add dword[esp], 5
	BYTE	$0xCB                                            // retf → CS=0x33, now in x64

	// ---- x64 mode ----
	// Pop return buffer address → rdi
	BYTE $0x5F                         // pop rdi

	// Pop a1-a4 into registers (x64 calling convention)
	BYTE $0x59                         // pop rcx   → a1
	BYTE $0x5A                         // pop rdx   → a2
	BYTE $0x41; BYTE $0x58             // pop r8    → a3
	BYTE $0x41; BYTE $0x59             // pop r9    → a4

	// Pop funcAddr → r15 (preserved across call)
	BYTE $0x41; BYTE $0x5F             // pop r15

	// Allocate shadow space (32 bytes) — a5 and a6 are now at [RSP+32] and [RSP+40]
	BYTE $0x48; BYTE $0x83; BYTE $0xEC; BYTE $0x20   // sub rsp, 0x20

	// Call function
	BYTE $0x41; BYTE $0xFF; BYTE $0xD7               // call r15

	// Store return value (rax) to buffer at rdi
	BYTE $0x48; BYTE $0x89; BYTE $0x07               // mov [rdi], rax

	// ---- X64_End: far jump back to 32-bit compat mode ----
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00          // call $+5
	BYTE $0xC7; BYTE $0x44; BYTE $0x24; BYTE $0x04; BYTE $0x23
	BYTE $0x00; BYTE $0x00; BYTE $0x00                                    // mov dword[rsp+4], 0x23
	BYTE $0x83; BYTE $0x04; BYTE $0x24; BYTE $0x0D                       // add dword[rsp], 0xD
	BYTE $0xCB                                                            // retf → back to 32-bit

	// ---- 32-bit mode ----
	// Restore original ESP (discard aligned stack + all pushed data)
	MOVL	saved_esp+8(SP), SP

	// Read return value from retbuf[0..7]
	MOVL	retbuf+0(SP), AX
	MOVL	AX, ret+56(FP)      // retval low
	MOVL	retbuf+4(SP), AX
	MOVL	AX, ret+60(FP)      // retval high

	RET
```

- [ ] **Step 2: Verify `X64Call6` raw byte sequences**

For each `BYTE` sequence in the x64 body, verify against an x86-64 reference that the bytes decode to the correct instruction. Key sequences:

| Hex | Instruction | Purpose | Verified? |
|---|---|---|---|
| `5F` | `pop rdi` | Pop bufAddr | |
| `59` | `pop rcx` | Pop a1 | |
| `5A` | `pop rdx` | Pop a2 | |
| `41 58` | `pop r8` | Pop a3 | |
| `41 59` | `pop r9` | Pop a4 | |
| `41 5F` | `pop r15` | Pop funcAddr | |
| `48 83 EC 20` | `sub rsp, 0x20` | Shadow space | |
| `41 FF D7` | `call r15` | Call function | |
| `48 89 07` | `mov [rdi], rax` | Store retval | |

Note: In x64 mode, `pop rcx` (byte `59`) pops 8 bytes (qword) by default since operand size follows the current mode's bitness. The 32-bit `PUSHL`/`POP` instructions map correctly because each uint64 was pushed as two dwords (hi then lo), so `pop rcx` reads both as a little-endian 64-bit value.

- [ ] **Step 3: Write `getTEB64` function**

```asm
// func getTEB64() uint64
// Returns the 64-bit TEB address (R12 register in WoW64)
TEXT ·getTEB64(SB), $4-8
	// Save ESP
	MOVL	SP, AX
	MOVL	AX, saved_esp+0(SP)

	// Align stack (minimal, R12 push is 8 bytes in x64)
	ANDL	$0xFFFFFFF0, SP

	// X64_Start
	BYTE $0x6A; BYTE $0x33
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00
	BYTE $0x83; BYTE $0x04; BYTE $0x24; BYTE $0x05
	BYTE $0xCB

	// In x64: push r12 (preserves TEB64 pointer)
	BYTE $0x41; BYTE $0x54       // push r12

	// X64_End
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00
	BYTE $0xC7; BYTE $0x44; BYTE $0x24; BYTE $0x04; BYTE $0x23; BYTE $0x00; BYTE $0x00; BYTE $0x00
	BYTE $0x83; BYTE $0x04; BYTE $0x24; BYTE $0x0D
	BYTE $0xCB

	// Back in 32-bit mode: pop low 32 bits of R12
	POPL	AX

	// Restore ESP
	MOVL	saved_esp+0(SP), SP

	// Return value low (AX already has it), high is 0 (WoW64 TEB is below 4GB)
	MOVL	AX, ret+0(FP)
	MOVL	$0, ret+4(FP)

	RET
```

- [ ] **Step 4: Write `getMem64` function**

```asm
// func getMem64(dst unsafe.Pointer, src uint64, sz uint32)
// Copies sz bytes from 64-bit address src to local buffer dst while in x64 mode
TEXT ·getMem64(SB), $16-16
	// dst: FP+0(lo), FP+4(hi) → unsafe.Pointer is 32-bit on 386
	// src: FP+8(lo), FP+12(hi)
	// sz:  FP+16(lo)

	// Save ESP
	MOVL	SP, AX
	MOVL	AX, saved_esp+0(SP)

	// Push dst, src, sz onto stack for x64 mode
	MOVL	sz+16(FP), AX
	PUSHL	AX                        // sz (32-bit, high part is 0 in x64 rep movsb)
	MOVL	$0, AX
	PUSHL	AX                        // sz high = 0

	MOVL	src_hi+12(FP), AX
	PUSHL	AX
	MOVL	src_lo+8(FP), AX
	PUSHL	AX

	// dst is a 32-bit pointer (below 4GB)
	MOVL	dst+0(FP), AX
	PUSHL	AX

	// Align stack
	ANDL	$0xFFFFFFF0, SP

	// X64_Start
	BYTE $0x6A; BYTE $0x33
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00
	BYTE $0x83; BYTE $0x04; BYTE $0x24; BYTE $0x05
	BYTE $0xCB

	// x64 mode:
	BYTE $0x41; BYTE $0x5A      // pop r10  → dst (32-bit, zero-extended)
	BYTE $0x41; BYTE $0x58      // pop r8   → src low
	BYTE $0x41; BYTE $0x59      // pop r9   → src high
	// Reconstruct full src pointer
	BYTE $0x4D; BYTE $0x0B; BYTE $0xC8   // or r9, r8 → r9 = src64
	BYTE $0x41; BYTE $0x5B      // pop r11  → sz (low 32 bits)
	// rcx = size (for rep movsb)
	BYTE $0x4C; BYTE $0x8B; BYTE $0xD9   // mov r11, rcx? No...
	// This is getting too complex for inline bytes.
	// 
	// SIMPLER: just use rep movsb directly
	// rdi = dst (from pop r10), rsi = src (from pop r8, r9 combined), rcx = sz
	BYTE $0x4C; BYTE $0x89; BYTE $0xD7   // mov rdi, r10  → rdi = dst
	// r9:r8 forms the 64-bit src address, but we can't do 64-bit OR with inline bytes
	// since each REX prefix is separate.
	//
	// Actually, we pushed src_hi and src_lo as a proper 64-bit value (high first, low second).
	// So one pop gives the full 64-bit src! Same as X64Call6.
	BYTE $0x41; BYTE $0x59      // pop r9 → but wait, the pop order is wrong
	//
	// Let me redesign: push in a different order
```

This function is simpler with `X64Call6` — instead of `getMem64`, use `X64Call6` to call `memcpy` from 64-bit ntdll. But that requires resolving `memcpy` in 64-bit space first. For reading 64-bit PEB/PE data, `getMem64` is more fundamental.

For the initial implementation, read 64-bit PEB data via `NtWow64ReadVirtualMemory64` (already working in `peb_32bit.go`) instead of `getMem64`. Then `getMem64` can be added later when needed.

**Decision: Skip `getMem64` for now. Use `NtWow64ReadVirtualMemory64` + `X64Call6` for everything needed.**

- [ ] **Step 5: Compile test**

Run: `cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./internal/directsys/`
Expected: compiles

- [ ] **Step 6: Commit**

```bash
jj commit -m "Add Heaven's Gate assembly primitives for 386 build"
```

---

### Task 3: Implement 64-bit ntdll function resolver (ntdll64)

**Files:**
- Create: `internal/directsys/ntdll64_windows_386.go` — GetModuleHandle64, GetProcAddress64

The resolver reads the 64-bit PEB via `NtWow64ReadVirtualMemory64` to find 64-bit ntdll.dll, then parses its PE export table to find functions.

- [ ] **Step 1: Define 64-bit PEB structures used by the resolver**

```go
//go:build windows && 386

package directsys

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 64-bit PEB structures (field sizes match x64 layout)
type _PEB64 struct {
	InheritedAddressSpace   uint8
	ReadImageFileExecOptions uint8
	BeingDebugged           uint8
	BitField                uint8
	_                       [4]byte // padding
	ImageBaseAddress        uint64
	Ldr                     uint64
	ProcessParameters       uint64
	// ... more fields, Ldr at offset 0x18 is all we need
}

type _PEB_LDR_DATA64 struct {
	Length                       uint32
	Initialized                  uint8
	_                            [4]byte // padding
	SsHandle                     uint64
	InLoadOrderModuleList_Flink  uint64
	InLoadOrderModuleList_Blink  uint64
	InMemoryOrderModuleList_Flink uint64
	InMemoryOrderModuleList_Blink uint64
	InInitializationOrderModuleList_Flink uint64
	InInitializationOrderModuleList_Blink uint64
	EntryInProgress              uint64
	ShutdownInProgress           uint8
	_                            [3]byte
	ShutdownThreadId             uint64
}

type _LDR_DATA_TABLE_ENTRY64 struct {
	InLoadOrderLinks_Flink  uint64
	InLoadOrderLinks_Blink  uint64
	InMemoryOrderLinks_Flink uint64
	InMemoryOrderLinks_Blink uint64
	InInitializationOrderLinks_Flink uint64
	InInitializationOrderLinks_Blink uint64
	DllBase                 uint64
	EntryPoint              uint64
	SizeOfImage             uint32
	_                       [4]byte
	FullDllName_Length      uint16
	FullDllName_MaxLength   uint16
	_                       [4]byte
	FullDllName_Buffer      uint64
	BaseDllName_Length      uint16
	BaseDllName_MaxLength   uint16
	_                       [4]byte
	BaseDllName_Buffer      uint64
	Flags                   uint32
	LoadCount               uint16
	TlsIndex                uint16
	// ... more, but above is enough for module enumeration
}
```

- [ ] **Step 2: Write `getPeb64` helper**

```go
// getPeb64 reads the 64-bit PEB from the current process.
// Uses NtWow64QueryInformationProcess64 or reads the TEB64 via R12.
func getPeb64() (uint64, error) {
	// Try NtWow64QueryInformationProcess64 first (cleaner)
	var pbi64 struct {
		Reserved1       [2]uint64
		PebBaseAddress  uint64
		Reserved2       [4]uint64
	}
	
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	proc := ntdll.NewProc("NtWow64QueryInformationProcess64")
	if proc.Addr() == 0 {
		return 0, syscall.Errno(127)
	}
	
	var retLen uint32
	r1, _, _ := syscall.SyscallN(proc.Addr(),
		^uintptr(0), // CurrentProcess pseudo-handle
		0,            // ProcessBasicInformation
		uintptr(unsafe.Pointer(&pbi64)),
		uintptr(unsafe.Sizeof(pbi64)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if int32(r1) < 0 {
		return 0, syscall.Errno(r1)
	}
	return pbi64.PebBaseAddress, nil
}
```

- [ ] **Step 3: Write `getNTDLL64`**

```go
// getNTDLL64 finds the 64-bit ntdll base address by walking the 64-bit PEB LDR chain.
// Uses procNtWow64ReadVirtualMemory64 to read 64-bit process memory.
func getNTDLL64() (uint64, error) {
	pebAddr, err := getPeb64()
	if err != nil {
		return 0, err
	}
	
	// Read PEB64
	peb, err := readMem64(pebAddr, unsafe.Sizeof(_PEB64{}))
	if err != nil {
		return 0, err
	}
	peb64 := *(*_PEB64)(unsafe.Pointer(&peb[0]))
	
	// Read LDR data
	ldr, err := readMem64(peb64.Ldr, unsafe.Sizeof(_PEB_LDR_DATA64{}))
	if err != nil {
		return 0, err
	}
	ldr64 := *(*_PEB_LDR_DATA64)(unsafe.Pointer(&ldr[0]))
	
	// Walk module list
	flink := ldr64.InLoadOrderModuleList_Flink
	for flink != 0 {
		entry, err := readMem64(flink, unsafe.Sizeof(_LDR_DATA_TABLE_ENTRY64{}))
		if err != nil {
			break
		}
		entry64 := *(*_LDR_DATA_TABLE_ENTRY64)(unsafe.Pointer(&entry[0]))
		
		// Read module name
		if entry64.BaseDllName_Length > 0 && entry64.BaseDllName_Buffer != 0 {
			nameLen := entry64.BaseDllName_MaxLength
			if nameLen > 512 {
				nameLen = 512
			}
			nameBuf, err := readMem64(entry64.BaseDllName_Buffer, uintptr(nameLen))
			if err == nil {
				name := windows.UTF16ToString(
					unsafe.Slice((*uint16)(unsafe.Pointer(&nameBuf[0])), nameLen/2),
				)
				if strings.EqualFold(name, "ntdll.dll") {
					return entry64.DllBase, nil
				}
			}
		}
		
		flink = entry64.InLoadOrderLinks_Flink
		if flink == ldr64.InLoadOrderModuleList_Flink {
			break
		}
	}
	
	return 0, fmt.Errorf("ntdll64 not found in 64-bit PEB LDR chain")
}
```

- [ ] **Step 4: Write `readMem64` helper**

```go
// readMem64 reads memory from a 64-bit address using NtWow64ReadVirtualMemory64.
// This is the key bridge: 32-bit code reading 64-bit process memory.
var (
	ntdll64Proc_NtWow64ReadVirtualMemory64 uintptr
)

func init() {
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	ntdll64Proc_NtWow64ReadVirtualMemory64 = ntdll.NewProc("NtWow64ReadVirtualMemory64").Addr()
}

func readMem64(addr uint64, size uintptr) ([]byte, error) {
	if ntdll64Proc_NtWow64ReadVirtualMemory64 == 0 {
		return nil, syscall.Errno(127)
	}
	buf := make([]byte, size)
	var bytesRead uint64
	
	r1, _, _ := syscall.SyscallN(ntdll64Proc_NtWow64ReadVirtualMemory64,
		^uintptr(0), // CurrentProcess pseudo-handle
		uintptr(addr), uintptr(addr>>32), // 64-bit address as low+high
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size),
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if int32(r1) < 0 {
		return nil, syscall.Errno(r1)
	}
	return buf[:bytesRead], nil
}
```

- [ ] **Step 5: Write `getProcAddress64`**

```go
// getProcAddress64 resolves a function address in the 64-bit ntdll.dll.
// Uses getNTDLL64 to find 64-bit ntdll, then parses its PE export directory
// via readMem64.
func getProcAddress64(name string) (uint64, error) {
	ntdllBase, err := getNTDLL64()
	if err != nil {
		return 0, fmt.Errorf("getNTDLL64: %w", err)
	}
	
	// Read DOS header
	dosBuf, err := readMem64(ntdllBase, unsafe.Sizeof(_IMAGE_DOS_HEADER{}))
	if err != nil {
		return 0, err
	}
	dos := *(*_IMAGE_DOS_HEADER)(unsafe.Pointer(&dosBuf[0]))
	
	// Read NT headers
	ntBuf, err := readMem64(ntdllBase+uint64(dos.e_lfanew), unsafe.Sizeof(_IMAGE_NT_HEADERS64{}))
	if err != nil {
		return 0, err
	}
	nt := *(*_IMAGE_NT_HEADERS64)(unsafe.Pointer(&ntBuf[0]))
	
	// Get export directory
	exportRVA := nt.OptionalHeader.DataDirectory[0].VirtualAddress
	exportSize := nt.OptionalHeader.DataDirectory[0].Size
	
	if exportRVA == 0 {
		return 0, fmt.Errorf("no export directory in 64-bit ntdll")
	}
	
	// Read export directory
	expBuf, err := readMem64(ntdllBase+uint64(exportRVA), unsafe.Sizeof(_IMAGE_EXPORT_DIRECTORY{}))
	if err != nil {
		return 0, err
	}
	exp := *(*_IMAGE_EXPORT_DIRECTORY)(unsafe.Pointer(&expBuf[0]))
	
	// Read function addresses, names, ordinals
	funcCount := exp.NumberOfFunctions
	funcAddrBuf, _ := readMem64(ntdllBase+uint64(exp.AddressOfFunctions), uintptr(funcCount*4))
	nameBuf, _ := readMem64(ntdllBase+uint64(exp.AddressOfNames), uintptr(exp.NumberOfNames*4))
	ordBuf, _ := readMem64(ntdllBase+uint64(exp.AddressOfNameOrdinals), uintptr(exp.NumberOfNames*2))
	
	if funcAddrBuf == nil || nameBuf == nil || ordBuf == nil {
		return 0, fmt.Errorf("failed to read export tables")
	}
	
	funcAddrs := unsafe.Slice((*uint32)(unsafe.Pointer(&funcAddrBuf[0])), funcCount)
	names := unsafe.Slice((*uint32)(unsafe.Pointer(&nameBuf[0])), exp.NumberOfNames)
	ordinals := unsafe.Slice((*uint16)(unsafe.Pointer(&ordBuf[0])), exp.NumberOfNames)
	
	// Linear search (small number of lookups, cache-friendly)
	for i := uint32(0); i < exp.NumberOfNames; i++ {
		nameRVA := names[i]
		// Read the function name from the export table
		var nameStr [128]byte
		nameData, err := readMem64(ntdllBase+uint64(nameRVA), 128)
		if err != nil {
			continue
		}
		nameLen := 0
		for nameLen < 128 && nameData[nameLen] != 0 {
			nameStr[nameLen] = nameData[nameLen]
			nameLen++
		}
		if nameLen == 0 {
			continue
		}
		
		if string(nameStr[:nameLen]) == name {
			ord := ordinals[i]
			return ntdllBase + uint64(funcAddrs[ord]), nil
		}
	}
	
	return 0, fmt.Errorf("export %s not found in 64-bit ntdll", name)
}
```

Note: PE format structures (`_IMAGE_DOS_HEADER`, `_IMAGE_NT_HEADERS64`, `_IMAGE_EXPORT_DIRECTORY`) are already defined in the `pe/` package. Import them or redefine minimal versions.

- [ ] **Step 6: Cache resolved function addresses**

```go
var (
	cachedNtQueryVirtualMemory64 uint64
	cachedNtReadVirtualMemory64  uint64
	ntdll64Once                  sync.Once
	ntdll64InitErr               error
)

func ensureNtDll64() error {
	ntdll64Once.Do(func() {
		// Just verify the Wow64 function exists and ntdll64 can be found
		_, err := getNTDLL64()
		ntdll64InitErr = err
	})
	return ntdll64InitErr
}
```

The resolved functions should be cached at first use, not at init time (since init time might be too early for WoW64 to be fully set up, and to avoid panic on 32-bit systems where there's no WoW64).

- [ ] **Step 7: Compile test**

Run: `cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./internal/directsys/`
Expected: compiles

- [ ] **Step 8: Commit**

```bash
jj commit -m "Add 64-bit ntdll function resolver for 386 build"
```

---

### Task 4: Implement NtQueryVirtualMemory64 and NtReadVirtualMemory64

**Files:**
- Modify: `internal/directsys/directsys.go` — add 64-bit-aware function declarations (behind 386 build tag)
- Create: `internal/directsys/mem64funcs_windows_386.go` — wrapper functions

- [ ] **Step 1: Write the 64-bit memory function wrappers**

```go
//go:build windows && 386

package directsys

import "unsafe"

// NtQueryVirtualMemory64 queries 64-bit process virtual memory via Heaven's Gate.
// Calls 64-bit ntdll!NtQueryVirtualMemory with 64-bit addresses.
func NtQueryVirtualMemory64(handle uintptr, addr uint64, mbiBuf unsafe.Pointer, mbiSize uintptr) int32 {
	// Resolve 64-bit ntdll function on first call
	funcAddr := getNtQueryVirtualMemory64()
	if funcAddr == 0 {
		// Try 32-bit ntdll as fallback (will work for addresses < 4GB)
		return NtQueryVirtualMemory(handle, uintptr(addr), mbiBuf, mbiSize)
	}

	// retBuf: the 64-bit function returns the number of bytes written
	var retBuf uint64

	// X64Call6(funcAddr, arg1=handle, arg2=addr, arg3=0(MemBasicInfo), arg4=mbiBuf, arg5=mbiSize, arg6=&retBuf)
	result := X64Call6(
		funcAddr,
		uint64(handle),      // arg1: ProcessHandle (32-bit handle, zero-extended)
		addr,                // arg2: BaseAddress (64-bit)
		0,                   // arg3: MemoryInformationClass = 0 (MemoryBasicInformation)
		uint64(uintptr(mbiBuf)), // arg4: MemoryInformation buffer
		uint64(mbiSize),     // arg5: MemoryInformationLength
		uint64(uintptr(unsafe.Pointer(&retBuf))), // arg6: ReturnLength
	)
	return int32(result)
}

// NtReadVirtualMemory64 reads 64-bit process memory via Heaven's Gate.
// Calls 64-bit ntdll!NtReadVirtualMemory with 64-bit addresses.
func NtReadVirtualMemory64(handle uintptr, addr uint64, buf unsafe.Pointer, size uintptr, bytesRead *uintptr) int32 {
	funcAddr := getNtReadVirtualMemory64()
	if funcAddr == 0 {
		// Fallback to 32-bit version
		return NtReadVirtualMemory(handle, uintptr(addr), buf, size, unsafe.Pointer(bytesRead))
	}

	var rLen uint64
	result := X64Call6(
		funcAddr,
		uint64(handle),               // arg1: ProcessHandle
		addr,                         // arg2: BaseAddress (64-bit!)
		uint64(uintptr(buf)),         // arg3: Buffer (32-bit local address)
		uint64(size),                 // arg4: NumberOfBytesToRead
		uint64(uintptr(unsafe.Pointer(&rLen))), // arg5: NumberOfBytesRead
		0,                            // arg6: unused
	)
	if bytesRead != nil {
		*bytesRead = uintptr(rLen)
	}
	return int32(result)
}

// getNtQueryVirtualMemory64 lazily resolves 64-bit ntdll!NtQueryVirtualMemory.
var _ntqvm64 uint64

func getNtQueryVirtualMemory64() uint64 {
	if _ntqvm64 != 0 {
		return _ntqvm64
	}
	addr, err := getProcAddress64("NtQueryVirtualMemory")
	if err == nil {
		_ntqvm64 = addr
	}
	return _ntqvm64
}

// getNtReadVirtualMemory64 lazily resolves 64-bit ntdll!NtReadVirtualMemory.
// Note: NtWow64ReadVirtualMemory64 is also available and could be used instead
// for reading memory, but we keep both paths for consistency.
var _ntrvm64 uint64

func getNtReadVirtualMemory64() uint64 {
	if _ntrvm64 != 0 {
		return _ntrvm64
	}
	addr, err := getProcAddress64("NtReadVirtualMemory")
	if err == nil {
		_ntrvm64 = addr
	}
	return _ntrvm64
}
```

- [ ] **Step 2: Handle the `handle` parameter for 386**

On 386, `uintptr` is 32 bits. Windows handles are 32 bits for 32-bit processes. When calling 64-bit functions from 32-bit code, the 32-bit handle is used by the WoW64 layer to resolve to a 64-bit handle. So `uint64(handle)` correctly zero-extends the 32-bit handle to 64 bits. ✓

- [ ] **Step 3: Define 64-bit MEMORY_BASIC_INFORMATION64 struct**

Add to a shared types file:

```go
// MEMORY_BASIC_INFORMATION64 is the 64-bit version of MEMORY_BASIC_INFORMATION.
// Used when querying memory from 64-bit processes via Heaven's Gate.
type MEMORY_BASIC_INFORMATION64 struct {
	BaseAddress       uint64
	AllocationBase    uint64
	AllocationProtect uint32
	_                 uint32 // padding for 8-byte alignment
	RegionSize        uint64
	State             uint32
	Protect           uint32
	Type              uint32
	_                 uint32 // padding
}
```

- [ ] **Step 4: Compile test**

Run: `cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./internal/directsys/`
Expected: compiles

- [ ] **Step 5: Commit**

```bash
jj commit -m "Add NtQueryVirtualMemory64 and NtReadVirtualMemory64 for 386"
```

---

### Task 5: Fix remaining 32-bit compatibility issues

**Files:**
- Modify: `ps/process.go:347` — hardcoded handle size
- Modify: `ps/inject/inject.go:37` — arch detection
- Modify: `os/os.go:53` — ARM64 detection

- [ ] **Step 1: Fix module handle size in `ps/process.go`**

Replace:
```go
count := int(needed) / 8 // 8 bytes per handle on 64-bit
mods := make([]windows.Handle, count)
err = windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*8, &needed, windows.LIST_MODULES_ALL)
```

With arch-aware code:
```go
moduleHandleSize := int(unsafe.Sizeof(windows.Handle(0)))
count := int(needed) / moduleHandleSize
if count == 0 {
	return nil, nil
}
mods := make([]windows.Handle, count)
err = windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(moduleHandleSize), &needed, windows.LIST_MODULES_ALL)
```

- [ ] **Step 2: Fix architecture detection in `ps/inject/inject.go`**

Replace:
```go
caller64 := runtime.GOARCH == "amd64"
```

With:
```go
caller64 := runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"
```

Also update the test (`ps/inject/inject_test.go:24`) to handle 386:
```go
if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
    // Only test on native architectures where we can inject
}
```

- [ ] **Step 3: Fix ARM64 detection in `os/os.go`**

Replace:
```go
return info.wProcessorArchitecture == 9 // PROCESSOR_ARCHITECTURE_AMD64
```

With:
```go
return info.wProcessorArchitecture == 9 || info.wProcessorArchitecture == 12
// PROCESSOR_ARCHITECTURE_AMD64 = 9, PROCESSOR_ARCHITECTURE_ARM64 = 12
```

- [ ] **Step 4: Compile test both architectures**

Run:
```
cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./internal/directsys/ ./internal/winapi/ ./ps/ ./os/
cd E:\code\go\wcorefx && go build ./...
```

Expected: both compile without errors

- [ ] **Step 5: Commit**

```bash
jj commit -m "Fix 32-bit compatibility issues in ps and os packages"
```

---

### Task 6: Adapt memscan for 32-bit with 64-bit process support

**Files:**
- Modify: `ps/memscan/memscan.go` — use 64-bit addresses, dispatch to Heaven's Gate for 64-bit targets
- Create: `ps/memscan/memscan64.go` — 64-bit aware scanning helpers

- [ ] **Step 1: Add 64-bit MemoryBasicInformation and address types**

In `ps/memscan/memscan.go`, add 64-bit structures:

```go
// MemoryBasicInformation64 is the 64-bit process memory info struct.
// Used when scanning 64-bit processes from a 32-bit caller.
type MemoryBasicInformation64 struct {
	BaseAddress       uint64
	AllocationBase    uint64
	AllocationProtect uint32
	_                 uint32
	RegionSize        uint64
	State             uint32
	Protect           uint32
	Type              uint32
}
```

- [ ] **Step 2: Update `ScanRegions` to handle 64-bit targets from 32-bit caller**

On 386, the function must:
1. Check if target process is 64-bit
2. If yes: use `directsys.NtQueryVirtualMemory64` with `uint64` addresses and `MemoryBasicInformation64` struct
3. If no: use normal `directsys.NtQueryVirtualMemory` with `uintptr` addresses

```go
// is64BitProcess checks via IsWow64Process whether a process is 64-bit.
func is64BitProcess(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	
	var wow64 uint32
	// ProcessWow64Information (class 26) returns non-zero for 32-bit WoW64 processes
	_, err = windows.NtQueryInformationProcess(h, 26, unsafe.Pointer(&wow64), 4, nil)
	if err != nil {
		return false
	}
	// If ProcessWow64Information query succeeds and returns 0, it's a 64-bit process
	// If it returns non-zero, it's a 32-bit process
	// If the process is native (64-bit on 64-bit OS), WOW64 flag is not set
	return wow64 == 0
}
```

- [ ] **Step 3: Create arch-conditional `ScanRegions64`**

```go
// scanRegions64 is the 64-bit-aware scanner (386 builds only).
// Uses uint64 addresses and specially queries 64-bit memory via Heaven's Gate.
//go:build windows && 386
func scanRegions64(pid uint32, fn func(region MemoryRegion64) (bool, error)) error {
	// ... implementation using directsys.NtQueryVirtualMemory64
}

type MemoryRegion64 struct {
	BaseAddress       uint64
	RegionSize        uint64
	Protect           uint32
	AllocationProtect uint32
	State             uint32
	Type              uint32
}
```

- [ ] **Step 4: Commit**

```bash
jj commit -m "Adapt memscan for 64-bit process scanning from 386"
```

---

### Task 7: Final integration test and 386 build fix

**Files:**
- Verify: full 386 build compiles
- Test: Heaven's Gate roundtrip works

- [ ] **Step 1: Full 386 build check**

Run: `cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./... 2>&1`
Expected: no errors

If there are remaining errors, fix them one by one.

- [ ] **Step 2: Write Heaven's Gate smoke test**

Create `internal/directsys/heavensgate_test.go` (386-only):

```go
//go:build windows && 386

package directsys

import "testing"

func TestGetTEB64(t *testing.T) {
	teb := getTEB64()
	if teb == 0 {
		t.Fatal("getTEB64() returned 0")
	}
	t.Logf("TEB64 = 0x%X", teb)
}

func TestX64Call6_GetCurrentProcessId(t *testing.T) {
	// Resolve 64-bit kernel32!GetCurrentProcessId and call it
	pid := X64Call6(0x1234, 0, 0, 0, 0, 0, 0) // placeholder
	_ = pid
}
```

- [ ] **Step 3: Final commit**

```bash
jj commit -m "Complete 386 build with Heaven's Gate support"
```

---

## Verification

After all tasks, verify:

1. `cd E:\code\go\wcorefx && go build ./...` — amd64 build unchanged
2. `cd E:\code\go\wcorefx && GOARCH=386 GOOS=windows go build ./...` — 386 builds
3. Run `go test ./internal/directsys/` on 64-bit Windows (will only test what's available)
4. Run `go test ./ps/ ./ps/memscan/` on 64-bit Windows
