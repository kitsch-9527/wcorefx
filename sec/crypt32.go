//go:build windows

package sec

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// crypt32.dll procedure wrapper for closing HCRYPTMSG handles.

var procCryptMsgClose = windows.NewLazySystemDLL("crypt32.dll").NewProc("CryptMsgClose")

// closeCryptMsg closes an HCRYPTMSG handle.
func closeCryptMsg(hMsg windows.Handle) {
	syscall.SyscallN(procCryptMsgClose.Addr(), uintptr(hMsg))
}

var procCryptMsgGetParam = windows.NewLazySystemDLL("crypt32.dll").NewProc("CryptMsgGetParam")

const _CMSG_SIGNER_UNAUTH_ATTR_PARAM = 10

// cryptMsgGetParam calls CryptMsgGetParam and returns the raw parameter data.
func cryptMsgGetParam(hMsg windows.Handle, paramType uint32, index uint32) ([]byte, error) {
	var size uint32
	r1, _, e1 := syscall.SyscallN(procCryptMsgGetParam.Addr(),
		uintptr(hMsg), uintptr(paramType), uintptr(index),
		0, uintptr(unsafe.Pointer(&size)))
	if r1 == 0 {
		return nil, e1
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	r1, _, e1 = syscall.SyscallN(procCryptMsgGetParam.Addr(),
		uintptr(hMsg), uintptr(paramType), uintptr(index),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r1 == 0 {
		return nil, e1
	}
	return buf[:size], nil
}
