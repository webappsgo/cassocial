//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentUserSID() (*windows.SID, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func validateCredentialFile(path string) error {
	userSID, err := currentUserSID()
	if err != nil {
		return fmt.Errorf("inspect current Windows user: %w", err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect Windows ACL for %s: %w", path, err)
	}
	if sd == nil {
		return fmt.Errorf("refusing credential file %s without a security descriptor", path)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(userSID) {
		return fmt.Errorf("refusing credential file %s not owned by the running user", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return fmt.Errorf("refusing credential file %s without a restrictive DACL", path)
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace == nil {
			return fmt.Errorf("refusing credential file %s with an unreadable DACL", path)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.Equals(userSID) {
				return fmt.Errorf("refusing credential file %s with access granted to another account", path)
			}
		default:
			return fmt.Errorf("refusing credential file %s with an unsupported access rule", path)
		}
	}
	return nil
}

func secureCredentialFile(path string) error {
	userSID, err := currentUserSID()
	if err != nil {
		return fmt.Errorf("inspect current Windows user: %w", err)
	}
	command := exec.Command("icacls.exe", path, "/inheritance:r", "/grant:r", "*"+userSID.String()+":F")
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("set restrictive Windows ACL for %s: %w: %s", path, err, output)
	}
	return validateCredentialFile(path)
}
