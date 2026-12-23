//go:build !windows

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

var (
	linuxStatPath = os.Stat
	linuxLookPath = exec.LookPath
	linuxReadDir  = os.ReadDir
	linuxReadFile = os.ReadFile
	linuxProcDir  = "/proc"
)

// DetectLinuxManager detects the active Linux init system used for this service.
func DetectLinuxManager() string {
	if _, err := linuxStatPath("/run/systemd/system"); err == nil {
		return "systemd"
	}
	if _, err := linuxStatPath("/sbin/openrc-run"); err == nil {
		if _, err := linuxStatPath("/run/openrc"); err == nil {
			return "openrc"
		}
	}
	if _, err := linuxStatPath("/etc/runit"); err == nil {
		return "runit"
	}
	if _, err := linuxLookPath("sv"); err == nil {
		return "runit"
	}
	if _, err := linuxLookPath("s6-svc"); err == nil && S6ScanDirectory() != "" {
		return "s6"
	}
	if _, err := linuxStatPath("/etc/init.d"); err == nil {
		if _, err := linuxLookPath("update-rc.d"); err == nil {
			return "sysv"
		}
		if _, err := linuxLookPath("chkconfig"); err == nil {
			return "sysv"
		}
	}
	return ""
}

// S6ScanDirectory returns the active s6 supervision directory when present.
func S6ScanDirectory() string {
	entries, err := linuxReadDir(linuxProcDir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		data, err := linuxReadFile(filepath.Join(linuxProcDir, entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(string(data), "\x00")
		if len(args) == 0 || filepath.Base(args[0]) != "s6-svscan" {
			continue
		}
		if len(args) > 1 && args[1] != "" {
			return args[1]
		}
		return "/run/service"
	}
	return ""
}

// SystemctlArgs adds the user-mode selector without changing caller arguments.
func SystemctlArgs(userMode bool, args ...string) []string {
	if !userMode {
		return append([]string(nil), args...)
	}
	result := make([]string, 1, len(args)+1)
	result[0] = "--user"
	return append(result, args...)
}

// RunLinuxAction controls a named service using the selected Linux init system.
func RunLinuxAction(manager, action, serviceName string, userMode bool, paths LinuxPaths) int {
	if manager == "systemd" {
		return RunCommand("systemctl", SystemctlArgs(userMode, action, serviceName)...)
	}
	if manager == "sysv" && action == "reload" {
		action = "restart"
	}
	switch manager {
	case "openrc":
		if action == "enable" || action == "disable" {
			verb := "del"
			if action == "enable" {
				verb = "add"
			}
			return RunCommand("rc-update", verb, serviceName, "default")
		}
		return RunCommand("rc-service", serviceName, action)
	case "sysv":
		return RunCommand(paths.SysVScript, action)
	case "runit":
		return RunCommand("sv", action, paths.RunitLink)
	case "s6":
		option := map[string]string{"start": "-u", "stop": "-d", "restart": "-r"}[action]
		if option == "" {
			fmt.Fprintf(os.Stderr, "error: unsupported s6 action %q\n", action)
			return 1
		}
		return RunCommand("s6-svc", option, filepath.Join(S6ScanDirectory(), serviceName))
	default:
		fmt.Fprintln(os.Stderr, "error: no supported service manager is running")
		return 1
	}
}

// DisableLinuxService stops and disables a service, removing supervision links
// where the init system represents enablement with a filesystem link.
func DisableLinuxService(manager, serviceName string, userMode bool, paths LinuxPaths) int {
	switch manager {
	case "systemd":
		return RunCommand("systemctl", SystemctlArgs(userMode, "disable", "--now", serviceName)...)
	case "openrc":
		if code := RunLinuxAction(manager, "stop", serviceName, userMode, paths); code != 0 {
			return code
		}
		return RunLinuxAction(manager, "disable", serviceName, userMode, paths)
	case "sysv":
		if code := RunLinuxAction(manager, "stop", serviceName, userMode, paths); code != 0 {
			return code
		}
		if _, err := linuxLookPath("update-rc.d"); err == nil {
			return RunCommand("update-rc.d", "-f", serviceName, "remove")
		}
		if code := RunCommand("chkconfig", serviceName, "off"); code != 0 {
			return code
		}
		return RunCommand("chkconfig", "--del", serviceName)
	case "runit":
		if _, err := os.Lstat(paths.RunitLink); err == nil {
			if code := RunCommand("sv", "down", paths.RunitLink); code != 0 {
				return code
			}
		}
		if err := os.Remove(paths.RunitLink); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "error: remove runit service link: %v\n", err)
			return 1
		}
		return 0
	case "s6":
		servicePath := filepath.Join(S6ScanDirectory(), serviceName)
		if _, err := os.Lstat(servicePath); err != nil {
			return 0
		}
		if code := RunCommand("s6-svc", "-d", servicePath); code != 0 {
			return code
		}
		if err := os.Remove(servicePath); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "error: remove s6 service link: %v\n", err)
			return 1
		}
		return RunCommand("s6-svscanctl", "-a", S6ScanDirectory())
	default:
		fmt.Fprintln(os.Stderr, "error: no supported service manager is running")
		return 1
	}
}

// LinuxPaths contains package-specific service locations needed by init systems.
type LinuxPaths struct {
	SysVScript string
	RunitLink  string
}

// RunCommand executes an init-system command with inherited stdout and stderr.
func RunCommand(name string, args ...string) int {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s %s failed: %v\n", name, strings.Join(args, " "), err)
		return 1
	}
	return 0
}
