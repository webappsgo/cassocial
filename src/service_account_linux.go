//go:build linux

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
)

var reservedServiceIDs = map[int]struct{}{
	980: {}, 981: {}, 982: {}, 983: {}, 984: {}, 985: {}, 986: {}, 987: {}, 988: {}, 989: {},
	990: {}, 991: {}, 992: {}, 993: {}, 994: {}, 995: {}, 996: {}, 997: {}, 998: {}, 999: {},
	101: {}, 102: {}, 103: {}, 104: {}, 105: {}, 106: {}, 107: {}, 108: {}, 109: {}, 110: {},
	170: {}, 171: {}, 172: {}, 173: {}, 174: {}, 175: {}, 176: {}, 177: {}, 178: {}, 179: {},
}

func ensureServiceAccount(cfg *config.Config, name string) error {
	name = strings.ToLower(name)
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges are required to create the system service account")
	}
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}

	account, userErr := user.Lookup(name)
	if userErr != nil {
		var missing user.UnknownUserError
		if !errors.As(userErr, &missing) {
			return fmt.Errorf("look up service account %q: %w", name, userErr)
		}
		id, err := findAvailableServiceID()
		if err != nil {
			return err
		}
		if err := createLinuxServiceAccount(name, cfg.DataDir, id); err != nil {
			return err
		}
		account, err = user.Lookup(name)
		if err != nil {
			return fmt.Errorf("look up created account %q: %w", name, err)
		}
	} else if userErr == nil {
		if _, err := user.LookupGroup(name); err != nil {
			return fmt.Errorf("service account %q exists without its required group: %w", name, err)
		}
	}

	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return fmt.Errorf("invalid UID for service account %q", name)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return fmt.Errorf("invalid GID for service account %q", name)
	}
	if uid != gid {
		return fmt.Errorf("service account %q UID and GID do not match", name)
	}

	runtimeDir := filepath.Join("/var/run", appPaths.InternalOrg(), name)
	dirs := append(serviceOwnedDirectories(cfg), runtimeDir)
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
			fmt.Fprintf(os.Stderr, "warning: cannot set backup directory ownership for %s: %v\n", cfg.BackupDir, err)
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

func logBackupDirectoryFailure(dir string, err error) {
	owner := "unknown"
	mode := "unknown"
	if info, statErr := os.Stat(dir); statErr == nil {
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			owner = strconv.FormatUint(uint64(stat.Uid), 10)
			if account, lookupErr := user.LookupId(owner); lookupErr == nil {
				owner = account.Username
			}
		}
	}
	log.Printf("Backup directory %q is not writable by service user %s (owner %s, mode %s): %v", dir, strings.ToLower(appPaths.InternalName()), owner, mode, err)
}

func checkBackupDirectory(dir string) error {
	probe, err := os.CreateTemp(dir, ".cassocial-write-probe-")
	if err != nil {
		return err
	}
	name := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Remove(name); err != nil {
		return err
	}
	return nil
}

func findAvailableServiceID() (int, error) {
	for id := 899; id >= 200; id-- {
		if _, reserved := reservedServiceIDs[id]; reserved {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err != nil {
			var missing user.UnknownUserIdError
			if !errors.As(err, &missing) {
				return 0, fmt.Errorf("check UID %d availability: %w", id, err)
			}
		} else {
			continue
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err != nil {
			var missing user.UnknownGroupIdError
			if !errors.As(err, &missing) {
				return 0, fmt.Errorf("check GID %d availability: %w", id, err)
			}
		} else {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available UID/GID in safe range 200-899")
}

func createLinuxServiceAccount(name, home string, id int) error {
	groupadd, groupErr := exec.LookPath("groupadd")
	useradd, userErr := exec.LookPath("useradd")
	if groupErr == nil && userErr == nil {
		if output, err := exec.Command(groupadd, "--system", "--gid", strconv.Itoa(id), name).CombinedOutput(); err != nil {
			return fmt.Errorf("create service group: %w: %s", err, output)
		}
		if output, err := exec.Command(useradd, "--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--home-dir", home, "--no-create-home", "--shell", "/sbin/nologin", "--comment", name+" service account", name).CombinedOutput(); err != nil {
			return fmt.Errorf("create service user: %w: %s", err, output)
		}
		return nil
	}
	addgroup, groupErr := exec.LookPath("addgroup")
	adduser, userErr := exec.LookPath("adduser")
	if groupErr == nil && userErr == nil {
		if output, err := exec.Command(addgroup, "-S", "-g", strconv.Itoa(id), name).CombinedOutput(); err != nil {
			return fmt.Errorf("create service group: %w: %s", err, output)
		}
		if output, err := exec.Command(adduser, "-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", name, "-h", home, "-s", "/sbin/nologin", "-g", name+" service account", name).CombinedOutput(); err != nil {
			return fmt.Errorf("create service user: %w: %s", err, output)
		}
		return nil
	}
	return fmt.Errorf("no supported Linux account tools found (need useradd/groupadd or BusyBox adduser/addgroup)")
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
	userdel, err := exec.LookPath("userdel")
	if err != nil {
		userdel, err = exec.LookPath("deluser")
	}
	if err != nil {
		return fmt.Errorf("no supported user deletion tool found")
	}
	if output, err := exec.Command(userdel, name).CombinedOutput(); err != nil {
		return fmt.Errorf("delete service user: %w: %s", err, output)
	}
	if _, err := user.LookupGroup(name); err != nil {
		var missing user.UnknownGroupError
		if errors.As(err, &missing) {
			return nil
		}
		return fmt.Errorf("look up service group %q: %w", name, err)
	}
	groupdel, err := exec.LookPath("groupdel")
	if err != nil {
		groupdel, err = exec.LookPath("delgroup")
	}
	if err != nil {
		return fmt.Errorf("no supported group deletion tool found")
	}
	if output, err := exec.Command(groupdel, name).CombinedOutput(); err != nil {
		return fmt.Errorf("delete service group: %w: %s", err, output)
	}
	return nil
}
