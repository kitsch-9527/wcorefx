//go:build windows

//lint:file-ignore ST1003 the names of the Windows API keep their spelling

package security

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// crypt32.dll procedure wrappers, lazily loaded.

var procCryptMsgClose = winapi.NewProc("crypt32.dll", "CryptMsgClose")

// closeCryptMsg closes an HCRYPTMSG handle.
func closeCryptMsg(hMsg uintptr) {
	procCryptMsgClose.Call(hMsg)
}

var procCryptMsgGetParam = winapi.NewProc("crypt32.dll", "CryptMsgGetParam")

const _CMSG_SIGNER_UNAUTH_ATTR_PARAM = 10
const _CMSG_SIGNER_INFO_PARAM = 6

// cryptMsgGetParam calls CryptMsgGetParam and returns the raw parameter data.
func cryptMsgGetParam(hMsg uintptr, paramType uint32, index uint32) ([]byte, error) {
	var size uint32
	_, err := procCryptMsgGetParam.CallRet(
		hMsg, uintptr(paramType), uintptr(index),
		0, uintptr(unsafe.Pointer(&size)))
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	_, err = procCryptMsgGetParam.CallRet(
		hMsg, uintptr(paramType), uintptr(index),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if err != nil {
		return nil, err
	}
	return buf[:size], nil
}
