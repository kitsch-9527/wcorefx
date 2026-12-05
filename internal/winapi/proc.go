//go:build windows

package winapi

import (
	"fmt"
	"sync"
	"syscall"
)

// Convention specifies how a Windows API returns errors.
type Convention int

const (
	ConvWin32       Convention = iota // r1 == 0 signals error, use GetLastError()
	ConvErrnoReturn                   // r1 is the error code (0 = success)
	ConvNTSTATUS                      // int32(r1) < 0 signals error
	ConvHandleRet                     // r1 == INVALID_HANDLE_VALUE (^uintptr(0)) signals error, use GetLastError()
)

// Proc wraps a Windows DLL procedure, deferring DLL loading until the first
// call, and normalising call conventions into Go error semantics.
type Proc struct {
	addr uintptr
	conv Convention

	// 懒加载字段 — 仅在首次 Call/CallRet 时触发 LoadLibrary+GetProcAddress
	dll     string
	name    string
	once    sync.Once
	loadErr error
	// 注意：不保存 DLL 模块句柄。LoadLibrary 递增引用计数后，
	// 由进程退出时 OS 自动卸载。需要时可加 handle + Close()。
}

// NewProc creates a lazy-loading Proc. The underlying DLL is not loaded until
// the first Call or CallRet. conv defaults to ConvWin32 if omitted.
func NewProc(dll, name string, conv ...Convention) *Proc {
	p := &Proc{
		dll:  dll,
		name: name,
	}
	if len(conv) > 0 {
		p.conv = conv[0]
	}
	return p
}

// load performs the actual DLL loading once (via sync.Once).
// Subsequent calls return the cached result (success or error).
func (p *Proc) load() error {
	p.once.Do(func() {
		h, err := syscall.LoadLibrary(p.dll)
		if err != nil {
			p.loadErr = fmt.Errorf("LoadLibrary(%s): %w", p.dll, err)
			return
		}
		addr, err := syscall.GetProcAddress(h, p.name)
		if err != nil {
			syscall.FreeLibrary(h)
			p.loadErr = fmt.Errorf("GetProcAddress(%s!%s): %w", p.dll, p.name, err)
			return
		}
		p.addr = addr
	})
	return p.loadErr
}

// Call invokes the procedure with the given arguments.
//
// Pointer arguments are written as uintptr(unsafe.Pointer(&x)) directly in
// the argument list. The //go:uintptrescapes directive makes the compiler
// keep those objects on the heap and alive for the duration of the call,
// which is the mechanism golang.org/x/sys/windows relies on for Proc.Call.
// Without it a stack growth between the conversion and the syscall would
// leave the callee with a stale address.
//
//go:uintptrescapes
func (p *Proc) Call(args ...uintptr) error {
	_, err := p.call(args)
	return err
}

// CallRet invokes the procedure and returns the r1 value alongside the error.
// Use when the caller needs the return value (e.g. an EvtHandle).
// Pointer arguments follow the same rules as for Call.
//
//go:uintptrescapes
func (p *Proc) CallRet(args ...uintptr) (uintptr, error) {
	return p.call(args)
}

// Addr returns the address of the procedure, loading the DLL if necessary.
// It is for callers that must issue the syscall themselves with
// syscall.SyscallN, for example to pass more arguments than Call supports.
func (p *Proc) Addr() (uintptr, error) {
	if err := p.load(); err != nil {
		return 0, err
	}
	return p.addr, nil
}

//go:noinline // 保守保留：CET shadow stack 在 inline 边界可能偏移
func (p *Proc) call(args []uintptr) (uintptr, error) {
	if err := p.load(); err != nil {
		return 0, err
	}
	r1, _, e1 := syscall.SyscallN(p.addr, args...)
	switch p.conv {
	case ConvErrnoReturn:
		if r1 != 0 {
			return r1, syscall.Errno(r1)
		}
	case ConvNTSTATUS:
		if int32(r1) < 0 {
			return r1, syscall.Errno(r1)
		}
	case ConvHandleRet:
		if r1 == ^uintptr(0) {
			if e1 != 0 {
				return 0, e1
			}
			return 0, syscall.EINVAL
		}
	default: // ConvWin32
		if r1 == 0 {
			if e1 != 0 {
				return 0, e1
			}
			return 0, syscall.EINVAL
		}
	}
	return r1, nil
}
