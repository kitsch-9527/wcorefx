//go:build windows

package winapi

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Convention specifies how a Windows API returns errors.
type Convention int

const (
	ConvWin32        Convention = iota // r1 == 0 signals error, use GetLastError()
	ConvErrnoReturn                     // r1 is the error code (0 = success)
	ConvNTSTATUS                        // int32(r1) < 0 signals error
	ConvHandleRet                       // r1 == INVALID_HANDLE_VALUE (^uintptr(0)) signals error, use GetLastError()
)

// Proc wraps a Windows DLL procedure, normalising call conventions into Go error semantics.
type Proc struct {
	addr uintptr
	conv Convention
}

// NewProc loads a system DLL procedure and returns a caller-ready Proc.
// conv defaults to ConvWin32 if omitted.
func NewProc(dll, name string, conv ...Convention) *Proc {
	p := &Proc{
		addr: windows.NewLazySystemDLL(dll).NewProc(name).Addr(),
	}
	if len(conv) > 0 {
		p.conv = conv[0]
	}
	return p
}

// Call invokes the procedure with the given arguments.
func (p *Proc) Call(args ...uintptr) error {
	_, err := p.call(args)
	return err
}

// CallRet invokes the procedure and returns the r1 value alongside the error.
// Use when the caller needs the return value (e.g. an EvtHandle).
func (p *Proc) CallRet(args ...uintptr) (uintptr, error) {
	return p.call(args)
}

//go:noinline
func (p *Proc) call(args []uintptr) (uintptr, error) {
	var r1 uintptr
	var e1 syscall.Errno
	switch len(args) {
	case 0:
		r1, _, e1 = syscall.Syscall(p.addr, 0, 0, 0, 0)
	case 1:
		r1, _, e1 = syscall.Syscall(p.addr, 1, args[0], 0, 0)
	case 2:
		r1, _, e1 = syscall.Syscall(p.addr, 2, args[0], args[1], 0)
	case 3:
		r1, _, e1 = syscall.Syscall(p.addr, 3, args[0], args[1], args[2])
	case 4:
		r1, _, e1 = syscall.Syscall6(p.addr, 4, args[0], args[1], args[2], args[3], 0, 0)
	case 5:
		r1, _, e1 = syscall.Syscall6(p.addr, 5, args[0], args[1], args[2], args[3], args[4], 0)
	case 6:
		r1, _, e1 = syscall.Syscall6(p.addr, 6, args[0], args[1], args[2], args[3], args[4], args[5])
	default:
		r1, _, e1 = syscall.SyscallN(p.addr, args...)
	}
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
