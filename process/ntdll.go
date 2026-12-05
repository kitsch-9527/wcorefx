//go:build windows

package process

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

const (
	ntStatusBufferTooSmall     = syscall.Errno(0xC0000023)
	ntStatusInfoLengthMismatch = syscall.Errno(0xC0000004)
)

func ntQueryObject(handle windows.Handle, infoClass objectInformationClass, buf []byte) ([]byte, error) {
	var returnLength uint32
	bufSize := uint32(len(buf))
	if bufSize == 0 {
		bufSize = 256
		buf = make([]byte, bufSize)
	}
	_, err := winapi.ProcNtQueryObject.CallRet(
		uintptr(handle),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(bufSize),
		uintptr(unsafe.Pointer(&returnLength)),
	)
	if err != nil && err != ntStatusBufferTooSmall && err != ntStatusInfoLengthMismatch {
		return nil, err
	}
	if err != nil {
		buf = make([]byte, returnLength)
		_, err = winapi.ProcNtQueryObject.CallRet(
			uintptr(handle),
			uintptr(infoClass),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(returnLength),
			uintptr(unsafe.Pointer(&returnLength)),
		)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func ntDuplicateObject(srcProc windows.Handle, srcHandle windows.Handle, dstProc windows.Handle, options uint32) (windows.Handle, error) {
	var targetHandle windows.Handle
	_, err := winapi.ProcNtDuplicateObject.CallRet(
		uintptr(srcProc),
		uintptr(srcHandle),
		uintptr(dstProc),
		uintptr(unsafe.Pointer(&targetHandle)),
		0,
		0,
		uintptr(options),
	)
	if err != nil {
		return 0, err
	}
	return targetHandle, nil
}
