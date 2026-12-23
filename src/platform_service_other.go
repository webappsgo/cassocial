//go:build !linux && !windows

package main

import (
	"bufio"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
)

func windowsServiceActive() bool { return false }

const freeBSDServiceTemplate = `#!/bin/sh
# PROVIDE: {internal_name}
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="{internal_name}"
rcvar="{internal_name}_enable"
pidfile="/var/run/{internal_org}-{internal_name}.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f {binary_path} --mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir} --pid {pid_file}"
start_precmd="{internal_name}_prestart"

{internal_name}_prestart()
{
    install -d -m 0755 /var/run/{internal_org}/{internal_name} {config_dir} {data_dir} {cache_dir} {log_dir}
    chown -R {internal_name}:{internal_name} {config_dir} {data_dir} {cache_dir} {log_dir}
}

load_rc_config $name
run_rc_command "$1"
`

func handlePlatformService(command string, cfg *config.Config) int {
	switch runtime.GOOS {
	case "darwin":
		return handleLaunchdService(command, cfg)
	case "freebsd":
		return handleFreeBSDService(command, cfg)
	default:
		fmt.Fprintf(os.Stderr, "error: service management is not implemented for %s\n", runtime.GOOS)
		return 1
	}
}

func handleLaunchdService(action string, cfg *config.Config) int {
	serviceName := launchdServiceLabel()
	if action == "--install" {
		return installLaunchdService(cfg)
	}
	if action == "--uninstall" {
		return uninstallPlatformService(cfg, "launchd")
	}
	if action == "--disable" {
		return launchdAction("disable", serviceName)
	}
	if action == "--help" {
		fmt.Println("Service commands: start, stop, restart, reload, --install, --disable, --uninstall")
		return 0
	}
	return launchdAction(action, serviceName)
}

func launchdServiceLabel() string {
	return "io.github." + appPaths.InternalOrg() + "." + appPaths.InternalName()
}

func launchdServicePath() string {
	if platformIsElevated() {
		return filepath.Join("/Library/LaunchDaemons", launchdServiceLabel()+".plist")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchdServiceLabel()+".plist")
}

func installLaunchdService(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	system := platformIsElevated()
	if system {
		if err := ensureServiceAccount(cfg, strings.ToLower(appPaths.InternalName())); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to prepare service account: %v\n", err)
			return 1
		}
	}
	path := launchdServicePath()
	if path == "" {
		fmt.Fprintln(os.Stderr, "error: cannot determine LaunchAgent path")
		return 1
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot determine service binary: %v\n", err)
		return 1
	}
	args := []string{binary, "--mode", "production", "--config", cfg.ConfigDir, "--data", cfg.DataDir, "--cache", cfg.CacheDir, "--log", cfg.LogDir, "--backup", cfg.BackupDir}
	if system {
		args = append(args, "--pid", config.DeterminePIDFile(""))
	}
	var body strings.Builder
	body.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n")
	body.WriteString("<key>Label</key><string>" + html.EscapeString(launchdServiceLabel()) + "</string>\n<key>ProgramArguments</key><array>\n")
	for _, arg := range args {
		body.WriteString("<string>" + html.EscapeString(arg) + "</string>\n")
	}
	body.WriteString("</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n")
	body.WriteString("<key>StandardOutPath</key><string>" + html.EscapeString(filepath.Join(cfg.LogDir, "stdout.log")) + "</string>\n")
	body.WriteString("<key>StandardErrorPath</key><string>" + html.EscapeString(filepath.Join(cfg.LogDir, "stderr.log")) + "</string>\n</dict></plist>\n")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: create launchd directory: %v\n", err)
		return 1
	}
	mode := os.FileMode(0600)
	if system {
		mode = 0644
	}
	if err := os.WriteFile(path, []byte(body.String()), mode); err != nil {
		fmt.Fprintf(os.Stderr, "error: write launchd plist %s: %v\n", path, err)
		return 1
	}
	if rc := launchdAction("install", launchdServiceLabel()); rc != 0 {
		return rc
	}
	fmt.Printf("launchd service installed and started: %s\n", path)
	return 0
}

func launchdAction(action, serviceName string) int {
	path := launchdServicePath()
	if path == "" {
		fmt.Fprintln(os.Stderr, "error: cannot determine launchd service path")
		return 1
	}
	domain := "system"
	if !platformIsElevated() {
		domain = fmt.Sprintf("gui/%d", os.Getuid())
	}
	target := domain + "/" + serviceName
	switch action {
	case "install", "start":
		if action == "install" {
			_ = runCommand("launchctl", "bootout", domain, path)
			if rc := runCommand("launchctl", "bootstrap", domain, path); rc != 0 {
				return rc
			}
		}
		return runCommand("launchctl", "kickstart", "-k", target)
	case "stop":
		return runCommand("launchctl", "kill", "SIGTERM", target)
	case "restart", "reload":
		return runCommand("launchctl", "kickstart", "-k", target)
	case "disable":
		return runCommand("launchctl", "bootout", domain, path)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown launchd action %q\n", action)
		return 1
	}
}

func handleFreeBSDService(action string, cfg *config.Config) int {
	serviceName := appPaths.InternalName()
	if action == "--install" {
		return installFreeBSDService(cfg)
	}
	if action == "--uninstall" {
		return uninstallPlatformService(cfg, "rcd")
	}
	if action == "--disable" {
		if rc := runCommand("service", serviceName, "stop"); rc != 0 {
			return rc
		}
		return runCommand("sysrc", "-x", serviceName+"_enable")
	}
	if action == "--help" {
		fmt.Println("Service commands: start, stop, restart, reload, --install, --disable, --uninstall")
		return 0
	}
	if action == "reload" {
		action = "restart"
	}
	return runCommand("service", serviceName, action)
}

func installFreeBSDService(cfg *config.Config) int {
	if !platformIsElevated() {
		fmt.Println("No user service manager is available on FreeBSD. Start the server with --daemon or ask an administrator to install the system service.")
		return 0
	}
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	if err := ensureServiceAccount(cfg, strings.ToLower(appPaths.InternalName())); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to prepare service account: %v\n", err)
		return 1
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot determine service binary: %v\n", err)
		return 1
	}
	path := filepath.Join("/usr/local/etc/rc.d", appPaths.InternalName())
	content := serviceTemplateReplacer(cfg, binary, appPaths.InternalName()).Replace(freeBSDServiceTemplate)
	if rc := writeExecutable(path, []byte(content)); rc != 0 {
		return rc
	}
	if rc := runCommand("sysrc", appPaths.InternalName()+"_enable=YES"); rc != 0 {
		return rc
	}
	if rc := runCommand("service", appPaths.InternalName(), "start"); rc != 0 {
		return rc
	}
	fmt.Printf("FreeBSD rc.d service installed and started: %s\n", path)
	return 0
}

func uninstallPlatformService(cfg *config.Config, manager string) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service uninstall requires loaded configuration")
		return 1
	}
	fmt.Fprint(os.Stderr, "This will delete ALL data, configs, and the system user. Continue? [y/N] ")
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && answer == "" {
		fmt.Fprintln(os.Stderr, "service uninstall cancelled")
		return 1
	}
	confirmed, parseErr := config.ParseBool(answer, false)
	if parseErr != nil || !confirmed {
		fmt.Fprintln(os.Stderr, "service uninstall cancelled")
		return 1
	}
	serviceName := appPaths.InternalName()
	if manager == "launchd" {
		if rc := launchdAction("disable", launchdServiceLabel()); rc != 0 {
			return rc
		}
	} else {
		if rc := runCommand("service", serviceName, "stop"); rc != 0 {
			return rc
		}
		if platformIsElevated() {
			if rc := runCommand("sysrc", "-x", serviceName+"_enable"); rc != 0 {
				return rc
			}
		}
	}
	servicePath := launchdServicePath()
	if manager == "rcd" {
		servicePath = filepath.Join("/usr/local/etc/rc.d", serviceName)
	}
	if servicePath != "" {
		if err := os.Remove(servicePath); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "error: remove service definition: %v\n", err)
			return 1
		}
	}
	for _, path := range []string{cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir, config.DeterminePIDFile("")} {
		if path == "" || filepath.Clean(path) == string(filepath.Separator) {
			fmt.Fprintf(os.Stderr, "error: refusing to remove unsafe path %q\n", path)
			return 1
		}
		if err := os.RemoveAll(path); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to remove %s: %v\n", path, err)
			return 1
		}
	}
	if platformIsElevated() {
		if err := removeManagedServiceAccount(strings.ToLower(serviceName)); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to remove managed service account: %v\n", err)
			return 1
		}
	}
	self, _ := os.Executable()
	fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", self)
	return 0
}
