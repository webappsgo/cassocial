//go:build windows

package config

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	appPaths "github.com/webappsgo/cassocial/src/path"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

var runPrivatePathICACLS = func(path string, args ...string) error {
	command := exec.Command("icacls.exe", append([]string{path}, args...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls failed: %w: %s", err, string(output))
	}
	return nil
}

var readPrivatePathACL = func(path string) (string, error) {
	command := exec.Command("icacls.exe", path)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("icacls inspection failed: %w: %s", err, string(output))
	}
	return string(output), nil
}

var isWindowsServiceContext = svc.IsWindowsService

var readPrivatePathOwnerSID = func(path string) (string, error) {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	if descriptor == nil {
		return "", fmt.Errorf("security descriptor is unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", fmt.Errorf("security descriptor has no owner")
	}
	return owner.String(), nil
}

var lookupPrivateServiceSID = func(account string) (string, error) {
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

func prepareConfigDropInDirectory(path string) (bool, error) {
	isService, err := isWindowsServiceContext()
	if err != nil {
		return false, fmt.Errorf("detect Windows service context: %w", err)
	}
	if !isService {
		return false, nil
	}
	err = enforceWindowsPrivateACL(path, true, "NT SERVICE\\"+appPaths.InternalName())
	if err == nil {
		return false, nil
	}
	return true, fmt.Errorf("secure drop-in directory ACL: %w", err)
}

func prepareConfigDropInFile(path string, symlink bool) (bool, error) {
	isService, err := isWindowsServiceContext()
	if err != nil {
		return false, fmt.Errorf("detect Windows service context: %w", err)
	}
	if !isService {
		return false, nil
	}
	if symlink {
		safe, err := windowsACLIsPrivate(path, "NT SERVICE\\"+appPaths.InternalName())
		if safe && err == nil {
			log.Printf("WARN: config drop-in symlink target %s has a read-only ACL limited to the service, SYSTEM, and Administrators; loading without changing permissions", path)
		}
		if err == nil && !safe {
			return true, fmt.Errorf("drop-in symlink target ACL is not limited to the service, SYSTEM, and Administrators")
		}
		return !safe, err
	}
	err = enforceWindowsPrivateACL(path, false, "NT SERVICE\\"+appPaths.InternalName())
	if err == nil {
		return false, nil
	}
	return true, fmt.Errorf("secure drop-in file ACL: %w", err)
}

func windowsACLIsPrivate(path, serviceAccount string) (bool, error) {
	ownerSID, err := readPrivatePathOwnerSID(path)
	if err != nil {
		return false, fmt.Errorf("inspect ACL owner: %w", err)
	}
	serviceSID, err := lookupPrivateServiceSID(serviceAccount)
	if err != nil {
		return false, fmt.Errorf("resolve service SID: %w", err)
	}
	if ownerSID != serviceSID && ownerSID != "S-1-5-18" && ownerSID != "S-1-5-32-544" {
		return false, nil
	}
	acl, err := readPrivatePathACL(path)
	if err != nil {
		return false, err
	}
	entries := 0
	principals := make(map[string]bool)
	allowed := map[string]bool{
		strings.ToLower(serviceAccount): true,
		"nt authority\\system":          true,
		"builtin\\administrators":       true,
		"s-1-5-18":                      true,
		"s-1-5-32-544":                  true,
	}
	for _, line := range strings.Split(acl, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		separator := strings.Index(line, ":(")
		if separator < 0 {
			continue
		}
		entries++
		name := strings.TrimSpace(line[:separator])
		if !allowed[name] {
			return false, nil
		}
		principals[name] = true
	}
	if entries == 0 {
		return false, fmt.Errorf("icacls returned no parseable ACL entries")
	}
	hasSystem := principals["nt authority\\system"] || principals["s-1-5-18"]
	hasAdministrators := principals["builtin\\administrators"] || principals["s-1-5-32-544"]
	return principals[strings.ToLower(serviceAccount)] && hasSystem && hasAdministrators, nil
}

func enforcePrivatePath(path string, directory bool) error {
	if directory {
		resolved, err := resolvePathForWrite(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(resolved, 0700); err != nil {
			return err
		}
		path = resolved
	} else {
		resolved, exists, err := existingPrivateFile(path)
		if err != nil || !exists {
			return err
		}
		path = resolved
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	isService, err := isWindowsServiceContext()
	if err != nil {
		return fmt.Errorf("detect Windows service context: %w", err)
	}
	if !isService {
		return nil
	}
	if !directory {
		return enforceWindowsPrivateACL(resolved, false, "NT SERVICE\\"+appPaths.InternalName())
	}
	return filepath.WalkDir(resolved, func(entryPath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return fmt.Errorf("unsupported private path entry type %s", entry.Type())
		}
		if err := enforceWindowsPrivateACL(entryPath, entry.IsDir(), "NT SERVICE\\"+appPaths.InternalName()); err != nil {
			return fmt.Errorf("protect ACL for %s: %w", entryPath, err)
		}
		return nil
	})
}

func enforceWindowsPrivateACL(path string, directory bool, serviceAccount string) error {
	if err := protectWindowsPrivatePath(path, directory, serviceAccount); err == nil {
		return nil
	} else {
		safe, inspectErr := windowsACLIsPrivate(path, serviceAccount)
		if inspectErr != nil {
			return fmt.Errorf("protect ACL: %w; inspect existing ACL: %v", err, inspectErr)
		}
		if !safe {
			return fmt.Errorf("protect ACL: %w; existing ACL includes an unapproved principal or omits a required account", err)
		}
		log.Printf("WARN: private path %s has a read-only ACL limited to the service, SYSTEM, and Administrators; using it without changing permissions: %v", path, err)
		return nil
	}
}

func protectWindowsPrivatePath(path string, directory bool, serviceAccount string) error {
	targets := []string{serviceAccount + ":F", "NT AUTHORITY\\SYSTEM:F", "BUILTIN\\Administrators:F"}
	if directory {
		targets = []string{serviceAccount + ":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F"}
	}
	resetArgs := []string{"/reset"}
	protectArgs := []string{"/inheritance:r", "/grant:r"}
	if err := runPrivatePathICACLS(path, "/setowner", serviceAccount); err != nil {
		return fmt.Errorf("set trusted service owner: %w", err)
	}
	if err := runPrivatePathICACLS(path, resetArgs...); err != nil {
		return fmt.Errorf("reset inherited ACLs: %w", err)
	}
	protectArgs = append(protectArgs, targets...)
	if err := runPrivatePathICACLS(path, protectArgs...); err != nil {
		return fmt.Errorf("apply protected service ACL: %w", err)
	}
	return nil
}
