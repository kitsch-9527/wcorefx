//go:build windows

package winapi

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// LookupSIDAccount 查找指定 SID 对应的域名和账户名。
func LookupSIDAccount(sid *windows.SID) (domain, name string, err error) {
	domain, name, _, err = lookupSIDAccount(sid)
	return
}

// LookupSIDAccountEx 查找指定 SID 对应的域名、账户名和 SID 类型。
func LookupSIDAccountEx(sid *windows.SID) (domain, name string, sidType uint32, err error) {
	return lookupSIDAccount(sid)
}

func lookupSIDAccount(sid *windows.SID) (domain, name string, sidType uint32, err error) {
	var userNameSize, domainSize uint32

	err = windows.LookupAccountSid(nil, sid, nil, &userNameSize, nil, &domainSize, &sidType)
	if err != nil {
		if err != windows.ERROR_INSUFFICIENT_BUFFER {
			return "", "", 0, fmt.Errorf("LookupAccountSid failed: %w", err)
		}
	}

	userName := make([]uint16, userNameSize)
	domainName := make([]uint16, domainSize)

	err = windows.LookupAccountSid(
		nil, sid,
		&userName[0], &userNameSize,
		&domainName[0], &domainSize,
		&sidType,
	)
	if err != nil {
		return "", "", 0, fmt.Errorf("LookupAccountSid failed: %w", err)
	}

	return windows.UTF16ToString(domainName[:domainSize]), windows.UTF16ToString(userName[:userNameSize]), sidType, nil
}
