//go:build freebsd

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

var reservedFreeBSDServiceIDs = map[int]struct{}{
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
	account, err := user.Lookup(name)
	if err != nil {
		var missing user.UnknownUserError
		if !errors.As(err, &missing) {
			return fmt.Errorf("look up service account %q: %w", name, err)
		}
		id, findErr := findAvailableFreeBSDServiceID()
		if findErr != nil {
			return findErr
		}
		if err := createFreeBSDServiceAccount(name, cfg.DataDir, id); err != nil {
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
		if err := createFreeBSDServiceGroup(name, gid); err != nil {
			return err
		}
	} else if group.Gid != account.Gid {
		return fmt.Errorf("service account %q primary group ID does not match", name)
	}
	return ownFreeBSDServiceDirectories(cfg, uid, gid)
}

func findAvailableFreeBSDServiceID() (int, error) {
	for id := 899; id >= 200; id-- {
		if _, reserved := reservedFreeBSDServiceIDs[id]; reserved {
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
	return 0, fmt.Errorf("no available UID/GID in safe range 200-899")
}

func createFreeBSDServiceAccount(name, home string, id int) error {
	if err := createFreeBSDServiceGroup(name, id); err != nil {
		return err
	}
	args := []string{"useradd", "-n", name, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/usr/sbin/nologin", "-c", name + " service account"}
	if output, err := exec.Command("pw", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("create FreeBSD service account: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func createFreeBSDServiceGroup(name string, id int) error {
	if _, err := user.LookupGroup(name); err == nil {
		return nil
	}
	if output, err := exec.Command("pw", "groupadd", "-n", name, "-g", strconv.Itoa(id)).CombinedOutput(); err != nil {
		return fmt.Errorf("create FreeBSD service group: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func ownFreeBSDServiceDirectories(cfg *config.Config, uid, gid int) error {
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
	if output, err := exec.Command("pw", "userdel", "-n", name).CombinedOutput(); err != nil {
		return fmt.Errorf("delete FreeBSD service account: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if _, err := user.LookupGroup(name); err == nil {
		if output, err := exec.Command("pw", "groupdel", "-n", name).CombinedOutput(); err != nil {
			return fmt.Errorf("delete FreeBSD service group: %w: %s", err, strings.TrimSpace(string(output)))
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
