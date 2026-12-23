//go:build darwin

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
)

var reservedMacServiceIDs = map[int]struct{}{
	980: {}, 981: {}, 982: {}, 983: {}, 984: {}, 985: {}, 986: {}, 987: {}, 988: {}, 989: {},
	990: {}, 991: {}, 992: {}, 993: {}, 994: {}, 995: {}, 996: {}, 997: {}, 998: {}, 999: {},
	101: {}, 102: {}, 103: {}, 104: {}, 105: {}, 106: {}, 107: {}, 108: {}, 109: {}, 110: {},
	170: {}, 171: {}, 172: {}, 173: {}, 174: {}, 175: {}, 176: {}, 177: {}, 178: {}, 179: {},
}

func ensureServiceAccount(cfg *config.Config, name string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges are required to create the system service account")
	}
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}
	name = strings.ToLower(name)
	legacyName := "_" + name
	if legacyAccount, err := user.Lookup(legacyName); err == nil {
		log.Printf("WARN: legacy macOS service account %q was found; application directories are being reassigned to %q; remove the legacy account manually when it is no longer needed", legacyAccount.Username, name)
	} else {
		var missing user.UnknownUserError
		if !errors.As(err, &missing) {
			return fmt.Errorf("look up legacy service account %q: %w", legacyName, err)
		}
	}
	account, err := user.Lookup(name)
	if err != nil {
		var missing user.UnknownUserError
		if !errors.As(err, &missing) {
			return fmt.Errorf("look up service account %q: %w", name, err)
		}
		id, findErr := findAvailableMacServiceID()
		if findErr != nil {
			return findErr
		}
		if err := createMacServiceAccount(name, cfg.DataDir, id); err != nil {
			return err
		}
		account, err = user.Lookup(name)
		if err != nil {
			return fmt.Errorf("look up created account %q: %w", name, err)
		}
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return fmt.Errorf("invalid UID for service account %q", name)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil || uid != gid {
		return fmt.Errorf("service account %q UID and GID must match", name)
	}
	group, err := user.LookupGroup(name)
	if err != nil {
		if err := createMacServiceGroup(name, gid); err != nil {
			return err
		}
	} else if group.Gid != account.Gid {
		return fmt.Errorf("service account %q primary group ID does not match", name)
	}
	return ownServiceDirectories(cfg, uid, gid)
}

func findAvailableMacServiceID() (int, error) {
	for id := 399; id >= 200; id-- {
		if _, reserved := reservedMacServiceIDs[id]; reserved {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available UID/GID in safe range 200-399")
}

func createMacServiceAccount(name, home string, id int) error {
	if err := createMacServiceGroup(name, id); err != nil {
		return err
	}
	commands := [][]string{
		{"dscl", ".", "-create", "/Users/" + name},
		{"dscl", ".", "-create", "/Users/" + name, "UniqueID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Users/" + name, "PrimaryGroupID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"},
		{"dscl", ".", "-create", "/Users/" + name, "RealName", name + " service account"},
		{"dscl", ".", "-create", "/Users/" + name, "NFSHomeDirectory", home},
		{"dscl", ".", "-create", "/Users/" + name, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + name, "IsHidden", "1"},
	}
	for _, args := range commands {
		if output, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("create macOS service account: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func createMacServiceGroup(name string, id int) error {
	if _, err := user.LookupGroup(name); err == nil {
		return nil
	}
	commands := [][]string{
		{"dscl", ".", "-create", "/Groups/" + name},
		{"dscl", ".", "-create", "/Groups/" + name, "PrimaryGroupID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Groups/" + name, "Password", "*"},
	}
	for _, args := range commands {
		if output, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("create macOS service group: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func ownServiceDirectories(cfg *config.Config, uid, gid int) error {
	dirs := serviceOwnedDirectories(cfg)
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if err := ownServiceDirectory(dir, cfg, uid, gid); err != nil {
			return err
		}
	}
	if err := ownPrivateServiceFiles(cfg, uid, gid); err != nil {
		return err
	}
	if cfg.BackupDir != "" {
		if err := ownBackupDirectory(cfg.BackupDir, uid, gid); err != nil {
			log.Printf("warning: cannot set backup directory ownership for %s: %v", cfg.BackupDir, err)
		}
	}
	return nil
}

func dropServicePrivileges(home string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	name := strings.ToLower(appPaths.InternalName())
	account, err := user.Lookup(name)
	if err != nil {
		return fmt.Errorf("look up service account %q: %w", name, err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return fmt.Errorf("invalid UID for service account %q", name)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return fmt.Errorf("invalid GID for service account %q", name)
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("set service group: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("set service user: %w", err)
	}
	if err := os.Setenv("HOME", home); err != nil {
		return fmt.Errorf("set service home: %w", err)
	}
	if os.Getuid() == 0 {
		return fmt.Errorf("service privilege drop did not take effect")
	}
	log.Printf("Dropped privileges to service account %s", name)
	return nil
}

func removeManagedServiceAccount(name string) error {
	account, err := user.Lookup(name)
	if err != nil {
		var missing user.UnknownUserError
		if errors.As(err, &missing) {
			return nil
		}
		return fmt.Errorf("look up service account %q: %w", name, err)
	}
	if account.Name != name+" service account" {
		return nil
	}
	if output, err := exec.Command("dscl", ".", "-delete", "/Users/"+name).CombinedOutput(); err != nil {
		return fmt.Errorf("delete macOS service account: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if _, err := user.LookupGroup(name); err == nil {
		if output, err := exec.Command("dscl", ".", "-delete", "/Groups/"+name).CombinedOutput(); err != nil {
			return fmt.Errorf("delete macOS service group: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func checkBackupDirectory(dir string) error {
	file, err := os.CreateTemp(dir, ".cassocial-write-probe-")
	if err != nil {
		return err
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

func logBackupDirectoryFailure(dir string, err error) {
	log.Printf("Backup directory %q is not writable by service user %s: %v", dir, strings.ToLower(appPaths.InternalName()), err)
}
