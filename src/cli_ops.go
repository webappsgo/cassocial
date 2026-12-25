package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/svcmgr"
	"golang.org/x/term"
)

// systemdUnitTemplate is the systemd unit file for cassocial
const systemdUnitTemplate = `[Unit]
Description=Cassocial - Self-hosted link aggregator and social profile
Documentation={docs_url}
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=20

[Service]
Type=simple
ExecStartPre=+/usr/bin/install -d -o {service_user} -g {service_user} -m 0755 {config_dir} {data_dir} {cache_dir} {log_dir} /var/run/{internal_org}/{internal_name}
ExecStart={binary_path} --mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir} --pid {pid_file}
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=cassocial
ProtectSystem=true
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=-{config_dir}
ReadWritePaths=-{data_dir}
ReadWritePaths=-{cache_dir}
ReadWritePaths=-{log_dir}
ReadWritePaths=-/var/run/{internal_org}/{internal_name}
ReadWritePaths=-{backup_dir}
ReadWritePaths=-/usr/local/bin

[Install]
WantedBy=multi-user.target
`

var rootInvokedCommand bool

func isRootInvokedCommand() bool {
	return rootInvokedCommand || os.Geteuid() == 0
}

const openRCServiceTemplate = `#!/sbin/openrc-run
name="{internal_name}"
description="Cassocial"
command="{binary_path}"
command_args="--mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir} --pid {pid_file}"
pidfile="/var/run/{internal_org}-{internal_name}.pid"
command_background=true
output_log="{log_dir}/server.log"
error_log="{log_dir}/error.log"

depend() {
    need net
    after firewall
    use dns logger
}

start_pre() {
    checkpath -d -m 0755 /var/run/{internal_org}
    checkpath -d -m 0755 /var/log/{internal_org}
    checkpath -d -m 0755 -o {service_user}:{service_user} {pid_dir}
    checkpath -d -m 0755 -o {service_user}:{service_user} {log_dir}
}
`

const sysVServiceTemplate = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          {internal_name}
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Cassocial
# Description:       Cassocial daemon
### END INIT INFO

NAME={internal_name}
DAEMON={binary_path}
DAEMON_USER={service_user}
DAEMON_ARGS="--mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir} --pid {pid_file}"
PIDFILE=/var/run/{internal_org}-{internal_name}.pid
LOGFILE={log_dir}/server.log

case "$1" in
    start)
        echo "Starting $NAME..."
        mkdir -p "$(dirname "$LOGFILE")"
        chown -R "$DAEMON_USER:$DAEMON_USER" "$(dirname "$LOGFILE")"
        start-stop-daemon --start --quiet --background --make-pidfile \
            --pidfile "$PIDFILE" --exec "$DAEMON" --no-close -- $DAEMON_ARGS >> "$LOGFILE" 2>&1
        ;;
    stop)
        echo "Stopping $NAME..."
        start-stop-daemon --stop --quiet --pidfile "$PIDFILE" --retry 30
        rm -f "$PIDFILE"
        ;;
    restart)
        "$0" stop
        sleep 1
        "$0" start
        ;;
    status)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "$NAME is running (pid $(cat "$PIDFILE"))"
            exit 0
        fi
        echo "$NAME is stopped"
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
exit 0
`

const runitServiceRunTemplate = `#!/bin/sh
exec {binary_path} --mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir} --pid {pid_file} 2>&1
`

const runitLogRunTemplate = `#!/bin/sh
exec svlogd -tt {log_dir}
`

const s6ServiceRunTemplate = `#!/bin/sh
exec {binary_path} --mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir} --pid {pid_file} 2>&1
`

const s6LogRunTemplate = `#!/bin/sh
exec s6-log n10 s1000000 {log_dir}
`

// systemdUnitPath is the path for the systemd unit file
var systemdUnitPath = filepath.Join("/etc/systemd/system", appPaths.InternalName()+".service")

var openRCServicePath = filepath.Join("/etc/init.d", appPaths.InternalName())

var sysVServicePath = filepath.Join("/etc/init.d", appPaths.InternalName())

var runitServiceDir = filepath.Join("/etc/sv", appPaths.InternalName())

var runitServiceLink = filepath.Join("/etc/service", appPaths.InternalName())

var s6ServiceDir = filepath.Join("/etc/s6/sv", appPaths.InternalName())

const systemdUserUnitTemplate = `[Unit]
Description=Cassocial
Documentation={docs_url}
After=network.target

[Service]
Type=simple
ExecStart={binary_path} --mode production --config {config_dir} --data {data_dir} --cache {cache_dir} --log {log_dir} --backup {backup_dir}
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=default.target
`

func systemdUnitPathForCurrentUser() string {
	if os.Geteuid() == 0 {
		return systemdUnitPath
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return systemdUserUnitPath(home, appPaths.InternalName())
}

func systemdUserUnitPath(home, serviceName string) string {
	if home == "" || serviceName == "" {
		return ""
	}
	return filepath.Join(home, ".config", "systemd", "user", serviceName+".service")
}

func systemctlArgsForUser(userMode bool, args ...string) []string {
	return svcmgr.SystemctlArgs(userMode, args...)
}

func runSystemctlForCurrentUser(args ...string) int {
	return runSystemctl(systemctlArgsForUser(os.Geteuid() != 0, args...)...)
}

func detectLinuxServiceManager() string {
	return svcmgr.DetectLinuxManager()
}

func s6ScanDirectory() string {
	return svcmgr.S6ScanDirectory()
}

// handleStatus checks the process marker when available and confirms HTTP health.
func handleStatus(cfg *config.Config, pidFile string, language ...string) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "cassocial: status cannot be checked without configuration")
		return 1
	}
	if pidFile != "" {
		running, pid, err := server.CheckPIDFile(pidFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cassocial: cannot read PID file: %v\n", err)
			return 1
		}
		if !running {
			fmt.Fprintln(os.Stderr, "cassocial: server is not running")
			return 1
		}
		fmt.Printf("Status: running (PID %d)\n", pid)
	}
	scheme := "http"
	if cfg.Server.SSL.Enabled && !cfg.Server.PortPair {
		scheme = "https"
	}
	listenURL := scheme + "://" + net.JoinHostPort(cfg.Server.Address, strconv.Itoa(cfg.Server.Port))
	if cfg.Server.PortPair {
		listenURL += ", https://" + net.JoinHostPort(cfg.Server.Address, strconv.Itoa(cfg.Server.HTTPSPort))
	}
	fmt.Printf("Listen: %s\n", listenURL)

	url := scheme + "://" + net.JoinHostPort(cfg.Server.Address, strconv.Itoa(cfg.Server.Port)) + "/server/healthz"
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cassocial: server health check failed: %v\n", err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		fmt.Fprintf(os.Stderr, "cassocial: server health check returned %s\n", resp.Status)
		return 1
	}
	fmt.Printf("Health: %s\n", resp.Status)
	printPersistedUpdateStatus(cfg, Version, time.Now().UTC(), language...)
	if pidFile == "" {
		fmt.Println("Status: healthy")
	}
	return 0
}

func printPersistedUpdateStatus(cfg *config.Config, version string, now time.Time, language ...string) {
	unknown := func(lastChecked time.Time) {
		if lastChecked.IsZero() {
			fmt.Println("Update: unknown")
			return
		}
		fmt.Printf("Update: unknown (last successful check %s)\n", formatClientTimestamp(lastChecked, cliLanguage(cfg, language...)))
	}
	if cfg == nil || cfg.Database.Driver == "" {
		unknown(time.Time{})
		return
	}
	if cfg.Database.Driver == "sqlite" {
		path := cfg.Database.ConnectionString()
		if path == "" || path == ":memory:" {
			unknown(time.Time{})
			return
		}
		if !strings.HasPrefix(path, "file:") {
			if !filepath.IsAbs(path) {
				path = filepath.Join(cfg.DataDir, "db", path)
			}
			if _, err := os.Stat(path); err != nil {
				unknown(time.Time{})
				return
			}
		}
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		unknown(time.Time{})
		return
	}
	defer func() { _ = db.Close() }()
	state, err := db.GetUpdateCheckState()
	if err != nil {
		unknown(time.Time{})
		return
	}
	if state.CheckedAt.IsZero() || state.CheckedAt.After(now) || now.Sub(state.CheckedAt) > 48*time.Hour || state.CurrentVersion != strings.TrimPrefix(version, "v") {
		unknown(state.CheckedAt)
		return
	}
	if state.Available {
		fmt.Printf("Update: available (%s)\n", state.LatestVersion)
	} else {
		fmt.Println("Update: current")
	}
	if tasks, err := db.ListSchedulerTasks(); err == nil {
		for _, task := range tasks {
			if task.ID == "update_check" && task.LastStatus == "failed" {
				fmt.Println("Update check task: failed; showing last successful result")
				break
			}
		}
	}
}

// daemonChildArgs removes daemon-only flags before the child re-executes normally.
func daemonChildArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	for _, argument := range args {
		if argument == "--daemon" || argument == "-daemon" || strings.HasPrefix(argument, "--daemon=") || strings.HasPrefix(argument, "-daemon=") {
			continue
		}
		filtered = append(filtered, argument)
	}
	return filtered
}

// handleDaemon re-executes the current binary in the background without the --daemon flag.
func handleDaemon(args []string) int {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine executable path:", err)
		return 1
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot resolve executable path: %v\n", err)
		return 1
	}

	cmd := exec.Command(self, daemonChildArgs(args)...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "error: failed to start daemon:", err)
		return 1
	}

	fmt.Printf("Cassocial started as daemon (PID %d)\n", cmd.Process.Pid)
	return 0
}

// handleService dispatches service lifecycle commands to the detected init system.
func handleService(subcmd string, cfg *config.Config) int {
	operations := svcmgr.Operations{}
	if runtime.GOOS != "linux" {
		operations.Install = func() int { return handlePlatformService("--install", cfg) }
		operations.Uninstall = func() int { return handlePlatformService("--uninstall", cfg) }
		operations.Disable = func() int { return handlePlatformService("--disable", cfg) }
		operations.Action = func(action string) int { return handlePlatformService(action, cfg) }
	} else {
		operations.Install = func() int { return installService(cfg) }
		operations.Uninstall = func() int { return uninstallService(cfg) }
		manager := detectLinuxServiceManager()
		serviceName := appPaths.InternalName()
		operations.Disable = func() int { return disableService(manager, serviceName) }
		operations.Action = func(action string) int {
			if action == "reload" && manager == "systemd" {
				return runSystemctlForCurrentUser("reload-or-restart", serviceName)
			}
			if action == "reload" {
				action = "restart"
			}
			return runServiceAction(manager, action, serviceName)
		}
	}
	return svcmgr.Dispatch(subcmd, operations, os.Stdout, os.Stderr)
}

// installService writes the systemd unit file and enables the service.
func installService(cfg *config.Config) int {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "error: --service --install is only supported on Linux")
		return 1
	}
	manager := detectLinuxServiceManager()
	if os.Geteuid() != 0 && manager != "systemd" {
		fmt.Println("No user service manager is available on this platform. Start the server with --daemon or ask an administrator to install the system service.")
		return 0
	}
	switch manager {
	case "openrc":
		return installOpenRCService(cfg)
	case "sysv":
		return installSysVService(cfg)
	case "runit":
		return installRunitService(cfg)
	case "s6":
		return installS6Service(cfg)
	case "systemd":
	default:
		fmt.Fprintln(os.Stderr, "error: no supported Linux service manager is running")
		return 1
	}
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	if manager == "systemd" && os.Geteuid() != 0 {
		return installSystemdUserService(cfg)
	}
	if os.Geteuid() == 0 {
		if err := ensureServiceAccount(cfg, strings.ToLower(appPaths.InternalName())); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to prepare service account: %v\n", err)
			return 1
		}
	}

	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine executable path:", err)
		return 1
	}

	// Resolve symlinks for the real binary path
	realSelf, err := filepath.EvalSymlinks(self)
	if err != nil {
		realSelf = self
	}

	unitContent := strings.NewReplacer(
		"{binary_path}", realSelf,
		"{service_user}", strings.ToLower(appPaths.InternalName()),
		"{internal_name}", appPaths.InternalName(),
		"{internal_org}", appPaths.InternalOrg(),
		"{config_dir}", cfg.ConfigDir,
		"{data_dir}", cfg.DataDir,
		"{cache_dir}", cfg.CacheDir,
		"{log_dir}", cfg.LogDir,
		"{backup_dir}", cfg.BackupDir,
		"{pid_file}", filepath.Join("/var/run", appPaths.InternalOrg(), appPaths.InternalName(), appPaths.InternalName()+".pid"),
	).Replace(systemdUnitTemplate)

	// Write unit file (requires root)
	if err := os.WriteFile(systemdUnitPathForCurrentUser(), []byte(unitContent), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to write unit file %s: %v\n", systemdUnitPathForCurrentUser(), err)
		fmt.Fprintln(os.Stderr, "hint: run with sudo or as root")
		return 1
	}

	fmt.Printf("Wrote systemd unit: %s\n", systemdUnitPathForCurrentUser())

	if rc := runSystemctlForCurrentUser("daemon-reload"); rc != 0 {
		return rc
	}
	if rc := runSystemctlForCurrentUser("enable", "--now", appPaths.InternalName()); rc != 0 {
		return rc
	}

	fmt.Println("Service installed and started successfully")
	return 0
}

func installSystemdUserService(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	path := systemdUnitPathForCurrentUser()
	if path == "" {
		fmt.Fprintln(os.Stderr, "error: cannot determine the current user's home directory")
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		fmt.Fprintf(os.Stderr, "error: create user service directory: %v\n", err)
		return 1
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot determine service binary: %v\n", err)
		return 1
	}
	content := serviceTemplateReplacer(cfg, binary, appPaths.InternalName()).Replace(systemdUserUnitTemplate)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "error: write user systemd unit %s: %v\n", path, err)
		return 1
	}
	if rc := runSystemctlForCurrentUser("daemon-reload"); rc != 0 {
		return rc
	}
	if rc := runSystemctlForCurrentUser("enable", "--now", appPaths.InternalName()); rc != 0 {
		return rc
	}
	fmt.Printf("User systemd service installed and started: %s\n", path)
	return 0
}

// uninstallService stops the service and removes its files after confirmation.
func uninstallService(cfg *config.Config) int {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "error: --service --uninstall is only supported on Linux")
		return 1
	}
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
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
	default:
		fmt.Fprintln(os.Stderr, "service uninstall cancelled")
		return 1
	}

	serviceName := appPaths.InternalName()
	manager := detectLinuxServiceManager()
	if manager == "" {
		fmt.Fprintln(os.Stderr, "error: no supported service manager is running")
		return 1
	}
	if rc := disableService(manager, serviceName); rc != 0 {
		return rc
	}
	servicePath := systemdUnitPathForCurrentUser()
	switch manager {
	case "openrc", "sysv":
		servicePath = openRCServicePath
	case "runit":
		servicePath = runitServiceDir
	case "s6":
		servicePath = s6ServiceDir
	}
	if err := os.RemoveAll(servicePath); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to remove unit file: %v\n", err)
		return 1
	}

	paths := []string{cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir, config.DeterminePIDFile("")}
	for _, path := range paths {
		if path == "" || filepath.Clean(path) == string(filepath.Separator) {
			fmt.Fprintf(os.Stderr, "error: refusing to remove unsafe path %q\n", path)
			return 1
		}
		if err := os.RemoveAll(path); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to remove %s: %v\n", path, err)
			return 1
		}
	}
	if os.Geteuid() == 0 {
		if err := removeManagedServiceAccount(strings.ToLower(serviceName)); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to remove managed service account: %v\n", err)
			return 1
		}
	}

	if manager == "systemd" {
		runSystemctlForCurrentUser("daemon-reload")
	}
	self, _ := os.Executable()
	fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", self)
	return 0
}

// runSystemctl runs systemctl with the given arguments.
func runSystemctl(args ...string) int {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: systemctl %s failed: %v\n", strings.Join(args, " "), err)
		return 1
	}
	return 0
}

func runServiceAction(manager, action, serviceName string) int {
	return svcmgr.RunLinuxAction(manager, action, serviceName, os.Geteuid() != 0, svcmgr.LinuxPaths{SysVScript: sysVServicePath, RunitLink: runitServiceLink})
}

func disableService(manager, serviceName string) int {
	return svcmgr.DisableLinuxService(manager, serviceName, os.Geteuid() != 0, svcmgr.LinuxPaths{SysVScript: sysVServicePath, RunitLink: runitServiceLink})
}

func runCommand(name string, args ...string) int {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s %s failed: %v\n", name, strings.Join(args, " "), err)
		return 1
	}
	return 0
}

func installOpenRCService(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	if os.Geteuid() == 0 {
		if err := ensureServiceAccount(cfg, strings.ToLower(appPaths.InternalName())); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to prepare service account: %v\n", err)
			return 1
		}
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine executable path:", err)
		return 1
	}
	if realSelf, resolveErr := filepath.EvalSymlinks(self); resolveErr == nil {
		self = realSelf
	}
	serviceName := appPaths.InternalName()
	content := strings.NewReplacer(
		"{binary_path}", self,
		"{internal_name}", serviceName,
		"{internal_org}", appPaths.InternalOrg(),
		"{service_user}", strings.ToLower(serviceName),
		"{config_dir}", cfg.ConfigDir,
		"{data_dir}", cfg.DataDir,
		"{cache_dir}", cfg.CacheDir,
		"{log_dir}", cfg.LogDir,
		"{backup_dir}", cfg.BackupDir,
		"{pid_file}", filepath.Join("/var/run", appPaths.InternalOrg(), serviceName, serviceName+".pid"),
		"{pid_dir}", filepath.Join("/var/run", appPaths.InternalOrg(), serviceName),
	).Replace(openRCServiceTemplate)
	if err := os.WriteFile(openRCServicePath, []byte(content), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to write OpenRC service file %s: %v\n", openRCServicePath, err)
		return 1
	}
	if err := os.Chmod(openRCServicePath, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to make OpenRC service executable: %v\n", err)
		return 1
	}
	if rc := runOpenRC("enable", serviceName); rc != 0 {
		return rc
	}
	if rc := runOpenRC("start", serviceName); rc != 0 {
		return rc
	}
	fmt.Printf("OpenRC service installed and started successfully: %s\n", openRCServicePath)
	return 0
}

func runOpenRC(action, serviceName string) int {
	var cmd *exec.Cmd
	if action == "enable" || action == "disable" {
		args := []string{"del", serviceName, "default"}
		if action == "enable" {
			args = []string{"add", serviceName, "default"}
		}
		cmd = exec.Command("rc-update", args...)
	} else {
		cmd = exec.Command("rc-service", serviceName, action)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: OpenRC %s %s failed: %v\n", action, serviceName, err)
		return 1
	}
	return 0
}

func installSysVService(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	if rc := prepareLinuxServiceAccount(cfg); rc != 0 {
		return rc
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine service binary:", err)
		return 1
	}
	serviceName := appPaths.InternalName()
	content := serviceTemplateReplacer(cfg, binary, serviceName).Replace(sysVServiceTemplate)
	if rc := writeExecutable(sysVServicePath, []byte(content)); rc != 0 {
		return rc
	}
	if _, err := exec.LookPath("update-rc.d"); err == nil {
		if rc := runCommand("update-rc.d", serviceName, "defaults"); rc != 0 {
			return rc
		}
	} else {
		if rc := runCommand("chkconfig", "--add", serviceName); rc != 0 {
			return rc
		}
		if rc := runCommand("chkconfig", serviceName, "on"); rc != 0 {
			return rc
		}
	}
	if rc := runServiceAction("sysv", "start", serviceName); rc != 0 {
		return rc
	}
	fmt.Printf("SysV service installed and started successfully: %s\n", sysVServicePath)
	return 0
}

func installRunitService(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	if rc := prepareLinuxServiceAccount(cfg); rc != 0 {
		return rc
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine service binary:", err)
		return 1
	}
	serviceName := appPaths.InternalName()
	replacer := serviceTemplateReplacer(cfg, binary, serviceName)
	for file, template := range map[string]string{
		filepath.Join(runitServiceDir, "run"):        runitServiceRunTemplate,
		filepath.Join(runitServiceDir, "log", "run"): runitLogRunTemplate,
	} {
		if rc := writeExecutable(file, []byte(replacer.Replace(template))); rc != 0 {
			return rc
		}
	}
	if err := os.MkdirAll(filepath.Dir(runitServiceLink), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: create runit service directory: %v\n", err)
		return 1
	}
	if rc := ensureServiceLink(runitServiceDir, runitServiceLink); rc != 0 {
		return rc
	}
	if rc := runCommand("sv", "up", runitServiceLink); rc != 0 {
		return rc
	}
	fmt.Printf("runit service installed and enabled: %s\n", runitServiceDir)
	return 0
}

func installS6Service(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	if rc := prepareLinuxServiceAccount(cfg); rc != 0 {
		return rc
	}
	scanDir := s6ScanDirectory()
	if scanDir == "" {
		fmt.Fprintln(os.Stderr, "error: cannot find the running s6-svscan directory")
		return 1
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine service binary:", err)
		return 1
	}
	serviceName := appPaths.InternalName()
	replacer := serviceTemplateReplacer(cfg, binary, serviceName)
	for file, template := range map[string]string{
		filepath.Join(s6ServiceDir, "run"):        s6ServiceRunTemplate,
		filepath.Join(s6ServiceDir, "log", "run"): s6LogRunTemplate,
	} {
		if rc := writeExecutable(file, []byte(replacer.Replace(template))); rc != 0 {
			return rc
		}
	}
	if rc := ensureServiceLink(s6ServiceDir, filepath.Join(scanDir, serviceName)); rc != 0 {
		return rc
	}
	if rc := runCommand("s6-svscanctl", "-a", scanDir); rc != 0 {
		return rc
	}
	if rc := runCommand("s6-svc", "-u", filepath.Join(scanDir, serviceName)); rc != 0 {
		return rc
	}
	fmt.Printf("s6 service installed and enabled: %s\n", s6ServiceDir)
	return 0
}

func prepareLinuxServiceAccount(cfg *config.Config) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "error: system service installation requires root privileges")
		return 1
	}
	if err := ensureServiceAccount(cfg, strings.ToLower(appPaths.InternalName())); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to prepare service account: %v\n", err)
		return 1
	}
	return 0
}

func resolveServiceBinary() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(self); resolveErr == nil {
		self = resolved
	}
	return self, nil
}

func serviceTemplateReplacer(cfg *config.Config, binary, serviceName string) *strings.Replacer {
	return strings.NewReplacer(
		"{binary_path}", binary,
		"{service_user}", strings.ToLower(serviceName),
		"{internal_name}", serviceName,
		"{internal_org}", appPaths.InternalOrg(),
		"{config_dir}", cfg.ConfigDir,
		"{data_dir}", cfg.DataDir,
		"{cache_dir}", cfg.CacheDir,
		"{log_dir}", cfg.LogDir,
		"{backup_dir}", cfg.BackupDir,
		"{pid_file}", filepath.Join("/var/run", appPaths.InternalOrg(), serviceName, serviceName+".pid"),
		"{docs_url}", config.ProjectDocsURL,
	)
}

func writeExecutable(path string, content []byte) int {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: create service directory %s: %v\n", filepath.Dir(path), err)
		return 1
	}
	if err := os.WriteFile(path, content, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: write service file %s: %v\n", path, err)
		return 1
	}
	if err := os.Chmod(path, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error: chmod service file %s: %v\n", path, err)
		return 1
	}
	return 0
}

func ensureServiceLink(target, link string) int {
	if existing, err := filepath.EvalSymlinks(link); err == nil {
		resolvedTarget, targetErr := filepath.EvalSymlinks(target)
		if targetErr == nil && existing == resolvedTarget {
			return 0
		}
		fmt.Fprintf(os.Stderr, "error: service link %s points to an unexpected target\n", link)
		return 1
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "error: inspect service link %s: %v\n", link, err)
		return 1
	}
	if err := os.Symlink(target, link); err != nil {
		fmt.Fprintf(os.Stderr, "error: create service link %s: %v\n", link, err)
		return 1
	}
	return 0
}

// handleMaintenance dispatches maintenance sub-commands.
// Connects to the DB when required.
func handleMaintenance(subcmd string, cfg *config.Config, appVersion, pidFile string, remainingArgs []string, language ...string) int {
	switch subcmd {
	case "--help":
		fmt.Println("Maintenance commands: backup, restore, adopt-sqlite-split, update, mode, setup, setup-token, secret, token, scheduler, --help")
		fmt.Println("  backup [file] [--password PASS] [--include-ssl] [--include-data]   Create a backup now")
		fmt.Println("  backup test [file]   Verify a backup without restoring it")
		fmt.Println("  restore [file] [--password PASS]  Restore a backup (encrypted archives prompt for a password)")
		fmt.Println("  adopt-sqlite-split   Back up and manually adopt a legacy SQLite database before first startup")
		fmt.Println("  mode enable|disable  Toggle maintenance mode")
		fmt.Println("  secret rotate installation_secret --confirm installation_secret --reason TEXT  Rotate the installation HMAC secret")
		fmt.Println("  secret rotate encryption_key --confirm encryption_key --reason TEXT  Rotate the at-rest encryption key")
		fmt.Println("  setup             Re-run first-run setup wizard")
		fmt.Println("  setup-token       Rotate and disclose a pending setup token (root + interactive TTY)")
		fmt.Println("  secret rotate {name}  Rotate a generated secret")
		fmt.Println("  token             Show a masked server token")
		fmt.Println("  scheduler history {task}  Show scheduled task run history")
		fmt.Println()
		fmt.Println("Exit Codes (0 success, 1 error, 2 usage; codes above 2 this command can return):")
		fmt.Println("65  invalid input data              66  input not found")
		fmt.Println("69  service unavailable             74  I/O error")
		fmt.Println("75  temporary failure, retry        77  permission denied")
		fmt.Println("78  configuration cannot be used")
		return 0

	case "backup":
		if len(remainingArgs) > 0 && remainingArgs[0] == "test" {
			filename := ""
			for _, arg := range remainingArgs[1:] {
				if strings.HasPrefix(arg, "--password") {
					fmt.Fprintln(os.Stderr, "error: backup test password must use the configured environment variable or an interactive prompt")
					return 1
				}
				if !strings.HasPrefix(arg, "-") {
					filename = arg
					break
				}
			}
			return runMaintenanceBackupTest(cfg, filename, "")
		}
		return runMaintenanceBackup(cfg, appVersion, extractPasswordFlag(remainingArgs), extractBackupFilename(remainingArgs), extractBackupOptions(remainingArgs))

	case "restore":
		filename, password := "", extractPasswordFlag(remainingArgs)
		for _, a := range remainingArgs {
			if !strings.HasPrefix(a, "--password") {
				filename = a
				break
			}
		}
		return runMaintenanceRestore(cfg, appVersion, pidFile, filename, password)

	case "adopt-sqlite-split":
		return runMaintenanceAdoptSQLiteSplit(cfg, pidFile)

	case "mode":
		if len(remainingArgs) == 0 {
			fmt.Fprintln(os.Stderr, "error: --maintenance mode requires enable or disable")
			return 1
		}
		return runMaintenanceMode(cfg, remainingArgs[0])

	case "secret":
		if len(remainingArgs) == 0 || remainingArgs[0] != "rotate" {
			fmt.Fprintln(os.Stderr, "error: --maintenance secret requires rotate encryption_key")
			return 2
		}
		return runMaintenanceSecretRotation(cfg, remainingArgs[1:])

	case "setup":
		return runMaintenanceSetup(cfg)

	case "setup-token":
		return runMaintenanceSetupToken(cfg)

	case "update":
		return runUpdateInstall(cfg)

	case "token":
		return runMaintenanceToken(cfg)

	case "scheduler":
		if len(remainingArgs) < 2 || remainingArgs[0] != "history" || strings.TrimSpace(remainingArgs[1]) == "" {
			fmt.Fprintln(os.Stderr, "error: --maintenance scheduler requires history {task}")
			return 2
		}
		return runMaintenanceSchedulerHistory(cfg, remainingArgs[1], language...)

	default:
		fmt.Fprintf(os.Stderr, "error: unknown maintenance command: %s\n", subcmd)
		fmt.Fprintln(os.Stderr, "Available: backup, restore, update, mode, setup, setup-token, secret, token, scheduler, --help")
		return 1
	}
}

func runMaintenanceToken(cfg *config.Config) int {
	if cfg == nil || len(cfg.Server.OperatorToken) < 8 || !strings.HasPrefix(cfg.Server.OperatorToken, "adm_") {
		fmt.Fprintln(os.Stderr, "error: server token is unavailable")
		return 1
	}
	token := cfg.Server.OperatorToken
	masked := "adm_" + strings.Repeat("•", len(token)-8) + token[len(token)-4:]
	fmt.Printf("Server token: %s\n", masked)
	return 0
}

func runMaintenanceSchedulerHistory(cfg *config.Config, taskID string, language ...string) int {
	if cfg == nil || strings.TrimSpace(cfg.Database.Driver) == "" || strings.TrimSpace(cfg.Database.ConnectionString()) == "" {
		fmt.Fprintln(os.Stderr, "error: scheduler history requires database configuration")
		return 1
	}
	if strings.EqualFold(cfg.Database.Driver, "sqlite") {
		path := cfg.Database.ConnectionString()
		if !strings.HasPrefix(path, "file:") && path != ":memory:" && !filepath.IsAbs(path) {
			path = filepath.Join(cfg.DataDir, "db", path)
		}
		if path != ":memory:" && !strings.HasPrefix(path, "file:") {
			if _, err := os.Stat(path); err != nil {
				fmt.Fprintf(os.Stderr, "error: scheduler database is unavailable: %v\n", err)
				return 1
			}
		}
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: connect to scheduler database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	history, err := db.ListSchedulerRuns(taskID, 100)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read scheduler history: %v\n", err)
		return 1
	}
	if len(history) == 0 {
		fmt.Printf("No run history for task %s.\n", taskID)
		return 0
	}
	fmt.Printf("Run history for %s:\n", taskID)
	for _, run := range history {
		started := formatClientTimestamp(time.Unix(run.StartedAt, 0), cliLanguage(cfg, language...))
		duration := time.Duration(run.DurationMS) * time.Millisecond
		detail := run.Error
		if detail == "" {
			detail = run.Status
		}
		fmt.Printf("%s  %s  %s  %s\n", started, duration, run.Status, detail)
	}
	return 0
}

func cliLanguage(cfg *config.Config, requested ...string) string {
	if len(requested) > 0 && strings.TrimSpace(requested[0]) != "" {
		return requested[0]
	}
	if cfg != nil && strings.TrimSpace(cfg.Server.I18N.DefaultLanguage) != "" {
		return cfg.Server.I18N.DefaultLanguage
	}
	return "en"
}

func runMaintenanceSetup(cfg *config.Config) int {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		fmt.Fprintln(os.Stderr, "error: --maintenance setup requires configuration")
		return 1
	}
	if strings.TrimSpace(cfg.Database.Driver) == "" || strings.TrimSpace(cfg.Database.ConnectionString()) == "" {
		return initializeFirstRunSetupToken(cfg)
	}
	complete, err := maintenanceSetupComplete(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: could not read setup state")
		return 1
	}
	if !complete {
		return initializeFirstRunSetupToken(cfg)
	}
	if !isRootInvokedCommand() {
		fmt.Fprintln(os.Stderr, "error: installed-server setup recovery requires root")
		return 1
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Fprintln(os.Stderr, "error: installed-server setup recovery requires an interactive TTY")
		return 1
	}

	reader := bufio.NewReader(os.Stdin)
	if _, err := fmt.Fprint(os.Stdout, "Primary admin recovery scope [credentials/mfa]: "); err != nil {
		fmt.Fprintln(os.Stderr, "error: could not display recovery scope prompt")
		return 1
	}
	scope, err := reader.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: could not read recovery scope")
		return 1
	}
	scope = strings.TrimSpace(scope)
	if scope != "credentials" && scope != "mfa" {
		fmt.Fprintln(os.Stderr, "error: recovery scope must be credentials or mfa")
		return 2
	}
	confirmation := "RESET PRIMARY ADMIN " + strings.ToUpper(scope)
	if _, err := fmt.Fprintf(os.Stdout, "Type %s to continue: ", confirmation); err != nil {
		fmt.Fprintln(os.Stderr, "error: could not display recovery confirmation prompt")
		return 1
	}
	typed, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(typed) != confirmation {
		fmt.Fprintln(os.Stderr, "error: recovery confirmation did not match")
		return 1
	}

	db, err := connectMaintenanceDatabase(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: open primary admin database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	admin, err := db.GetPrimaryAdmin()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read primary admin: %v\n", err)
		return 1
	}
	if scope == "mfa" {
		if err := db.ClearPrimaryAdminMFAForRecovery(admin.ID); err != nil {
			fmt.Fprintf(os.Stderr, "error: clear primary admin MFA: %v\n", err)
			return 1
		}
		if err := appendMaintenanceAudit(cfg.LogDir, "admin.mfa_recovered", admin.Username, map[string]string{"actor": "root"}); err != nil {
			fmt.Fprintf(os.Stderr, "error: record primary admin MFA recovery: %v\n", err)
			return 1
		}
		fmt.Println("Primary admin MFA recovery completed.")
		return 0
	}

	var token string
	if store.IsClusterDatabase(cfg.Database.Driver) {
		token, err = beginClusterPrimaryAdminRecovery(db, "credentials")
	} else {
		if err := initializeRecoveryTokenStore(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: initialize recovery token store: %v\n", err)
			return 1
		}
		tokenStore, openErr := server.OpenSetupTokenStore(cfg.ConfigDir)
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "error: open recovery token store: %v\n", openErr)
			return 1
		}
		token, err = tokenStore.BeginRecovery("credentials")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: start primary admin credential recovery: %v\n", err)
		return 1
	}
	if err := appendMaintenanceAudit(cfg.LogDir, "admin.credentials_recovery_started", admin.Username, map[string]string{"actor": "root"}); err != nil {
		fmt.Fprintf(os.Stderr, "error: record primary admin credential recovery: %v\n", err)
		return 1
	}
	fmt.Printf("Recovery token (shown once): %s\n", token)
	return 0
}

func beginClusterPrimaryAdminRecovery(db *store.DB, scope string) (string, error) {
	existing, err := db.GetPrimaryAdminRecoveryMarker()
	replacesRestore := err == nil && scope == "credentials" && (existing.Scope == "restore" || existing.ReplacesRestore)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read existing cluster recovery marker: %w", err)
	}
	requestID, err := server.GenerateRandomToken(16)
	if err != nil {
		return "", fmt.Errorf("generate cluster recovery request ID: %w", err)
	}
	claimed, err := db.TryClaimPrimaryAdminRecovery(context.Background(), requestID, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if !claimed {
		return "", fmt.Errorf("another cluster recovery request is active")
	}
	defer func() { _ = db.ReleasePrimaryAdminRecoveryClaim(context.Background(), requestID) }()
	token, err := server.GenerateRandomToken(16)
	if err != nil {
		return "", fmt.Errorf("generate cluster recovery token: %w", err)
	}
	marker := store.PrimaryAdminRecoveryMarker{Scope: scope, Hash: server.HashToken(token), ReplacesRestore: replacesRestore}
	if err := db.SetPrimaryAdminRecoveryMarker(context.Background(), marker); err != nil {
		return "", err
	}
	if err := db.ReleasePrimaryAdminRecoveryClaim(context.Background(), requestID); err != nil {
		return "", fmt.Errorf("release cluster recovery claim: %w", err)
	}
	return token, nil
}

func initializeFirstRunSetupToken(cfg *config.Config) int {
	tokenStore, token, err := server.EnsureSetupToken(cfg.ConfigDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: initialize first-run setup token: %v\n", err)
		return 1
	}
	if token == "" {
		if tokenStore != nil {
			fmt.Fprintf(os.Stderr, "First-run setup token is already pending; use --maintenance setup-token from an interactive TTY to replace it.\n")
		}
		return 0
	}
	if term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Printf("Setup token (shown once): %s\n", token)
		return 0
	}
	fmt.Fprintln(os.Stderr, "First-run setup token was stored without disclosure; run --maintenance setup-token from an interactive TTY to replace and display it.")
	return 0
}

func initializeRecoveryTokenStore(cfg *config.Config) error {
	_, _, err := server.EnsureSetupToken(cfg.ConfigDir)
	return err
}

func connectMaintenanceDatabase(cfg *config.Config) (*store.DB, error) {
	return store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
}

func appendMaintenanceAudit(logDir, action, username string, details map[string]string) error {
	if strings.TrimSpace(logDir) == "" || strings.TrimSpace(action) == "" || strings.TrimSpace(username) == "" {
		return errors.New("maintenance audit fields are incomplete")
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return fmt.Errorf("create audit directory: %w", err)
	}
	extra := make(map[string]string, len(details))
	for key, value := range details {
		extra[key] = value
	}
	entry := map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"level":     "audit",
		"user_id":   username,
		"message":   action + " on server_admin",
		"extra":     extra,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(logDir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	writeErr := file.Chmod(0600)
	if writeErr == nil {
		_, writeErr = file.Write(append(data, '\n'))
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("write audit event: %w", errors.Join(writeErr, closeErr))
	}
	return nil
}

func formatClientTimestamp(value time.Time, language string) string {
	zone := time.Local
	if name := strings.TrimSpace(os.Getenv("TZ")); name != "" {
		if configured, err := time.LoadLocation(name); err == nil {
			zone = configured
		}
	}
	return commonI18n.FormatTimeInZone(value, language, zone)
}

func runMaintenanceSetupToken(cfg *config.Config) int {
	if !isRootInvokedCommand() {
		fmt.Fprintln(os.Stderr, "error: --maintenance setup-token requires root")
		return 1
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Fprintln(os.Stderr, "error: --maintenance setup-token requires an interactive TTY")
		return 1
	}
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		fmt.Fprintln(os.Stderr, "error: --maintenance setup-token requires configuration")
		return 1
	}
	complete, err := maintenanceSetupComplete(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: could not read setup state")
		return 1
	}
	if complete {
		if store.IsClusterDatabase(cfg.Database.Driver) {
			db, dbErr := connectMaintenanceDatabase(cfg)
			if dbErr != nil {
				fmt.Fprintln(os.Stderr, "error: could not read cluster recovery state")
				return 1
			}
			defer func() { _ = db.Close() }()
			if _, markerErr := db.GetPrimaryAdminRecoveryMarker(); errors.Is(markerErr, sql.ErrNoRows) {
				fmt.Fprintln(os.Stderr, "setup is already complete")
				return 2
			} else if markerErr != nil {
				fmt.Fprintln(os.Stderr, "error: could not read cluster recovery state")
				return 1
			}
			token, rotateErr := rotateClusterPrimaryAdminRecoveryToken(db)
			if rotateErr != nil {
				fmt.Fprintf(os.Stderr, "error: could not rotate pending recovery token: %v\n", rotateErr)
				return 1
			}
			_, _ = fmt.Fprintf(os.Stdout, "Setup token (shown once): %s\n", token)
			return 0
		}
		store, storeErr := server.OpenSetupTokenStore(cfg.ConfigDir)
		if storeErr != nil {
			fmt.Fprintln(os.Stderr, "setup is already complete")
			return 2
		}
		if _, _, _, recoveryPending := store.RecoveryState(); !recoveryPending {
			fmt.Fprintln(os.Stderr, "setup is already complete")
			return 2
		}
	}
	tokenStore, err := server.OpenSetupTokenStore(cfg.ConfigDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: there is no pending setup token to rotate: %v\n", err)
		return 1
	}
	token, err := tokenStore.Rotate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: could not rotate pending setup token: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(os.Stdout, "Setup token (shown once): %s\n", token)
	return 0
}

func rotateClusterPrimaryAdminRecoveryToken(db *store.DB) (string, error) {
	existing, err := db.GetPrimaryAdminRecoveryMarker()
	if err != nil {
		return "", err
	}
	requestID, err := server.GenerateRandomToken(16)
	if err != nil {
		return "", err
	}
	claimed, err := db.TryClaimPrimaryAdminRecovery(context.Background(), requestID, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if !claimed {
		return "", fmt.Errorf("another cluster recovery request is active")
	}
	defer func() { _ = db.ReleasePrimaryAdminRecoveryClaim(context.Background(), requestID) }()
	token, err := server.GenerateRandomToken(16)
	if err != nil {
		return "", err
	}
	marker := store.PrimaryAdminRecoveryMarker{Scope: existing.Scope, Hash: server.HashToken(token), ReplacesRestore: existing.ReplacesRestore}
	if err := db.SetPrimaryAdminRecoveryMarker(context.Background(), marker); err != nil {
		return "", err
	}
	if err := db.ReleasePrimaryAdminRecoveryClaim(context.Background(), requestID); err != nil {
		return "", fmt.Errorf("release cluster recovery claim: %w", err)
	}
	return token, nil
}

func maintenanceSetupComplete(cfg *config.Config) (bool, error) {
	if cfg == nil || strings.TrimSpace(cfg.Database.Driver) == "" || strings.TrimSpace(cfg.Database.ConnectionString()) == "" {
		return false, fmt.Errorf("database configuration is unavailable")
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		return false, err
	}
	initialized, err := db.GetSetting("initialized")
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	return config.IsTruthy(initialized), nil
}

func runMaintenanceAdoptSQLiteSplit(cfg *config.Config, pidFile string) int {
	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	if driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" {
		fmt.Fprintln(os.Stderr, "error: SQLite database adoption requires the SQLite driver")
		return 1
	}
	if err := ensureMaintenanceServerStopped(cfg, pidFile); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	databasePath := cfg.Database.ConnectionString()
	if strings.HasPrefix(strings.ToLower(databasePath), "file:") {
		databaseURL, err := url.Parse(databasePath)
		if err != nil || databaseURL.Host != "" && databaseURL.Host != "localhost" || databaseURL.Path == "" {
			fmt.Fprintln(os.Stderr, "error: SQLite adoption requires a local file database URL")
			return 1
		}
		databasePath = databaseURL.Path
	} else if strings.Contains(databasePath, "://") || strings.TrimSpace(databasePath) == "" {
		fmt.Fprintln(os.Stderr, "error: SQLite adoption requires a local database file path")
		return 1
	}
	if err := store.AdoptLegacySQLiteSplit(databasePath, cfg.BackupDir); err != nil {
		fmt.Fprintf(os.Stderr, "error: SQLite database adoption failed: %v\n", err)
		return 1
	}
	fmt.Printf("SQLite database adoption completed for %s. Start cassocial normally.\n", databasePath)
	return 0
}

func extractBackupFilename(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--password" {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--password=") || strings.HasPrefix(args[i], "-") {
			continue
		}
		return args[i]
	}
	return ""
}

func extractBackupOptions(args []string) service.BackupOptions {
	options := service.BackupOptions{}
	for _, arg := range args {
		switch arg {
		case "--include-ssl":
			options.IncludeSSL = true
		case "--include-data":
			options.IncludeData = true
		}
	}
	return options
}

func runMaintenanceBackupTest(cfg *config.Config, filename, password string) int {
	svc := service.NewBackupService(cfg, nil)
	needsPassword := strings.HasSuffix(filename, ".enc")
	if filename == "" {
		backups, err := svc.ListBackups()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: backup test failed: %v\n", err)
			return 1
		}
		for _, backup := range backups {
			if backup.Type == "incremental" && strings.HasSuffix(backup.Filename, ".enc") {
				needsPassword = true
			}
		}
		newest, err := svc.NewestFullBackup()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: backup test failed: %v\n", err)
			return 1
		}
		needsPassword = needsPassword || strings.HasSuffix(newest.Filename, ".enc")
	}
	if password == "" {
		password = os.Getenv(strings.ToUpper(appPaths.InternalName()) + "_BACKUP_PASSWORD")
	}
	if needsPassword && password == "" {
		secret, err := readMaintenanceSecret("Enter backup password: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: backup test failed: %v\n", err)
			return 1
		}
		password = string(secret)
		defer zeroSecret(secret)
	}
	results, err := svc.TestBackup(filename, password)
	for _, result := range results {
		if result.Passed {
			fmt.Printf("PASS %s\n", result.Filename)
			for _, check := range result.Checks {
				fmt.Printf("  %s: %s\n", check.Name, check.Status)
			}
			for _, file := range result.Files {
				fmt.Printf("  PASS %s\n", file.Path)
			}
		} else {
			fmt.Printf("FAIL %s: %s\n", result.Filename, result.Reason)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: backup verification failed: %v\n", err)
		return 1
	}
	return 0
}

// extractPasswordFlag pulls a "--password VALUE" or "--password=VALUE" pair
// out of remainingArgs, returning "" if not present.
func extractPasswordFlag(remainingArgs []string) string {
	for i, a := range remainingArgs {
		if val, ok := strings.CutPrefix(a, "--password="); ok {
			return val
		}
		if a == "--password" && i+1 < len(remainingArgs) {
			return remainingArgs[i+1]
		}
	}
	return ""
}

// runMaintenanceBackup creates a backup of the database and uploaded files.
// When password is non-empty the backup is AES-256-GCM encrypted
// (AI.md PART 22 "Backup Encryption").
func runMaintenanceBackup(cfg *config.Config, appVersion, password, filename string, options service.BackupOptions) int {
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot connect to database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()

	svc := service.NewBackupService(cfg, db)
	svc.AppVersion = appVersion

	backup, err := svc.CreateBackupWithOptions("manual", password, filename, options)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: backup failed: %v\n", err)
		return 1
	}

	fmt.Printf("Backup created: %s (%d bytes)\n", backup.Filename, backup.Size)
	return 0
}

// runMaintenanceRestore restores from a named backup file. password is
// required when filename ends in .enc (AI.md PART 22 "Backup Encryption");
// omitting it for an encrypted backup surfaces a clear CLI error instructing
// the operator to pass --password (AI.md PART 22 "Compliance Mode
// Enforcement" documents the same clear-error pattern for backups).
func runMaintenanceRestore(cfg *config.Config, appVersion, pidFile, filename, password string) int {
	if err := ensureMaintenanceServerStopped(cfg, pidFile); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := authorizeMaintenanceRestore(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: restore authorization failed: %v\n", err)
		return 1
	}
	svc := service.NewBackupService(cfg, nil)
	svc.AppVersion = appVersion
	if filename == "" {
		backup, err := svc.NewestFullBackup()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: restore failed: %v\n", err)
			return 1
		}
		filename = backup.Filename
	}
	if !confirmMaintenanceRestore(filename) {
		fmt.Fprintln(os.Stderr, "restore cancelled")
		return 1
	}
	if strings.HasSuffix(filename, ".enc") && password == "" {
		password = os.Getenv(strings.ToUpper(appPaths.InternalName()) + "_BACKUP_PASSWORD")
		if password == "" {
			secret, err := readMaintenanceSecret("Enter backup password: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			password = string(secret)
			defer zeroSecret(secret)
		}
	}
	scheduledPassword := ""
	if strings.HasSuffix(filename, ".enc") {
		scheduledPassword = os.Getenv(strings.ToUpper(appPaths.InternalName()) + "_BACKUP_PASSWORD_NEW")
		if scheduledPassword == "" {
			secret, err := readMaintenanceSecret("Enter new scheduled-backup password: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			scheduledPassword = string(secret)
			defer zeroSecret(secret)
			confirmation, err := readMaintenanceSecret("Confirm scheduled-backup password: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			defer zeroSecret(confirmation)
			if scheduledPassword != string(confirmation) {
				fmt.Fprintln(os.Stderr, "error: scheduled-backup passwords do not match")
				return 1
			}
		}
	}
	fmt.Fprintln(os.Stderr, "Verifying backup integrity...")
	if err := svc.RestoreBackupWithPasswords(filename, password, scheduledPassword); err != nil {
		fmt.Fprintf(os.Stderr, "error: restore failed: %v\n", err)
		return 1
	}
	if store.IsClusterDatabase(cfg.Database.Driver) {
		db, err := connectMaintenanceDatabase(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: restored cluster recovery state could not be opened: %v\n", err)
			return 1
		}
		token, markerErr := beginClusterPrimaryAdminRecovery(db, "restore")
		closeErr := db.Close()
		if markerErr != nil || closeErr != nil {
			fmt.Fprintf(os.Stderr, "error: could not create restored cluster recovery marker: %v\n", errors.Join(markerErr, closeErr))
			return 1
		}
		if term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Printf("Restore verification token (shown once): %s\n", token)
		} else {
			fmt.Fprintln(os.Stderr, "Restore verification token was stored without disclosure; run --maintenance setup-token from an interactive TTY to display it.")
		}
	}

	fmt.Printf("Restored from backup: %s\n", filename)
	return 0
}

func ensureMaintenanceServerStopped(cfg *config.Config, pidFile string) error {
	if cfg.Server.PIDFile && pidFile != "" {
		running, pid, err := server.CheckPIDFile(pidFile)
		if err != nil {
			return fmt.Errorf("cannot check server PID file: %w", err)
		}
		if running {
			return fmt.Errorf("offline restore requires the server to be stopped (PID %d is running)", pid)
		}
	}
	addresses := []string{cfg.Server.Address, "127.0.0.1", "::1"}
	seen := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		ip := net.ParseIP(strings.Trim(address, "[]"))
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		target := net.JoinHostPort(ip.String(), strconv.Itoa(cfg.Server.Port))
		if _, exists := seen[target]; exists {
			continue
		}
		seen[target] = struct{}{}
		connection, err := net.DialTimeout("tcp", target, 200*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			return fmt.Errorf("offline restore requires the server to be stopped (a listener is active on %s)", target)
		}
	}
	return nil
}

func authorizeMaintenanceRestore(cfg *config.Config) error {
	if isRootInvokedCommand() {
		return nil
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		return fmt.Errorf("restore requires root or administrator credentials: %w", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("check restore authorization: %w", err)
	}
	admins, err := db.ListServerAdmins()
	if err != nil {
		return fmt.Errorf("check restore authorization: %w", err)
	}
	if len(admins) == 0 {
		return nil
	}
	current, err := osuser.Current()
	if err != nil || current.Username != appPaths.InternalName() {
		return fmt.Errorf("restore requires administrator authorization; run as root or the service user")
	}
	reader := bufio.NewReader(os.Stdin)
	username, err := readPromptLine(reader, os.Stderr, "Administrator username: ")
	if err != nil {
		return err
	}
	password, err := readMaintenanceSecret("Administrator password: ")
	if err != nil {
		return err
	}
	auth := server.NewAuth(db, "")
	_, admin, loginErr := auth.Login(username, string(password))
	zeroSecret(password)
	if errors.Is(loginErr, server.Err2FARequired) && admin != nil {
		code, promptErr := readPromptLine(reader, os.Stderr, "Two-factor code: ")
		if promptErr != nil {
			return promptErr
		}
		_, admin, loginErr = auth.LoginWith2FA(admin.ID, code)
	}
	if loginErr != nil || admin == nil {
		return fmt.Errorf("invalid administrator credentials")
	}
	isAdmin, err := auth.IsServerAdmin(admin.ID)
	if err != nil || !isAdmin {
		return fmt.Errorf("restore requires Server Admin credentials")
	}
	return nil
}

func confirmMaintenanceRestore(filename string) bool {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false
	}
	fmt.Fprintf(os.Stderr, "This will overwrite server data using %s. Type RESTORE to continue: ", filename)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err == nil && strings.TrimSpace(line) == "RESTORE"
}

func readMaintenanceSecret(prompt string) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, fmt.Errorf("interactive terminal required to enter credentials")
	}
	if _, err := fmt.Fprint(os.Stderr, prompt); err != nil {
		return nil, err
	}
	secret, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return secret, nil
}

func readPromptLine(reader *bufio.Reader, output io.Writer, prompt string) (string, error) {
	if _, err := fmt.Fprint(output, prompt); err != nil {
		return "", err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", fmt.Errorf("input cannot be empty")
	}
	return line, nil
}

func zeroSecret(secret []byte) {
	for i := range secret {
		secret[i] = 0
	}
}

// runMaintenanceMode enables or disables maintenance mode.
func runMaintenanceMode(cfg *config.Config, action string) int {
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot connect to database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()

	mm := server.NewMaintenanceMode(db)
	enabled, err := config.ParseBool(action, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: unknown mode action: %s (use enable or disable)\n", action)
		return 1
	}
	if enabled {
		if err := mm.Enable(""); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to enable maintenance mode: %v\n", err)
			return 1
		}
		fmt.Println("Maintenance mode enabled")
	} else {
		if err := mm.Disable(); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to disable maintenance mode: %v\n", err)
			return 1
		}
		fmt.Println("Maintenance mode disabled")
	}

	return 0
}

func runMaintenanceSecretRotation(cfg *config.Config, args []string) int {
	if len(args) == 0 || (args[0] != "installation_secret" && args[0] != "encryption_key") {
		fmt.Fprintln(os.Stderr, "error: secret rotation supports installation_secret or encryption_key")
		return 2
	}
	secretName := args[0]
	if runtime.GOOS != "windows" && !isRootInvokedCommand() && cfg.Server.OperatorToken == "" {
		fmt.Fprintln(os.Stderr, "error: root or server.token authorization is required")
		return 1
	}
	confirm, reason := "", ""
	for index := 1; index < len(args); index++ {
		argument := args[index]
		value, hasValue := strings.CutPrefix(argument, "--confirm=")
		if hasValue {
			confirm = value
			continue
		}
		value, hasValue = strings.CutPrefix(argument, "--reason=")
		if hasValue {
			reason = value
			continue
		}
		if argument == "--confirm" || argument == "--reason" {
			if index+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s requires a value\n", argument)
				return 2
			}
			index++
			if argument == "--confirm" {
				confirm = args[index]
			} else {
				reason = args[index]
			}
			continue
		}
		fmt.Fprintf(os.Stderr, "error: unknown secret rotation option %q\n", argument)
		return 2
	}
	if confirm == "" && term.IsTerminal(int(os.Stdin.Fd())) {
		reader := bufio.NewReader(os.Stdin)
		var err error
		confirm, err = readPromptLine(reader, os.Stderr, "Type "+secretName+" to confirm: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	}
	if confirm != secretName {
		fmt.Fprintf(os.Stderr, "error: pass --confirm %s or confirm interactively\n", secretName)
		return 1
	}
	if len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		fmt.Fprintln(os.Stderr, "error: --reason must contain 10 to 500 characters")
		return 2
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot connect to database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot initialize database schema: %v\n", err)
		return 1
	}
	if err := service.RecoverEncryptionKeyRotation(cfg, db); err != nil {
		fmt.Fprintln(os.Stderr, "error: could not recover prior encryption key rotation")
		return 1
	}
	if err := service.RecoverInstallationSecretRotation(cfg.ConfigDir, cfg.LogDir, db); err != nil {
		fmt.Fprintln(os.Stderr, "error: could not recover prior installation secret rotation")
		return 1
	}
	actor := "cli:server.token"
	if runtime.GOOS == "windows" || isRootInvokedCommand() {
		actor = "cli:root"
	}
	if secretName == "installation_secret" {
		if err := service.RotateInstallationSecret(cfg.ConfigDir, cfg.LogDir, db, actor, "local", strings.TrimSpace(reason)); err != nil {
			fmt.Fprintf(os.Stderr, "error: installation secret rotation failed: %v\n", err)
			return 1
		}
		fmt.Println("Installation secret rotated; the previous secret is retained for 7 days.")
	} else {
		if err := service.RotateEncryptionKey(cfg, db, actor, "local", strings.TrimSpace(reason)); err != nil {
			fmt.Fprintf(os.Stderr, "error: encryption key rotation failed: %v\n", err)
			return 1
		}
		fmt.Println("Encryption key rotated; the previous key is retained for 30 days.")
	}
	return 0
}

type githubReleaseListItem struct {
	TagName    string `json:"tag_name"`
	Name       string `json:"name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	HTMLURL    string `json:"html_url"`
	Assets     []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
	PublishedAt time.Time `json:"published_at"`
}

var githubReleaseListAPIURL = "https://api.github.com/repos/webappsgo/cassocial/releases?per_page=100"
var updateMetadataHTTPClient = &http.Client{Timeout: 15 * time.Second}
var updateDownloadHTTPClient = &http.Client{Timeout: 5 * time.Minute}

// handleUpdate dispatches update sub-commands.
func handleUpdate(subcmd string, remainingArgs []string, cfg *config.Config) int {
	switch subcmd {
	case "--help", "-h", "help":
		printUpdateHelp(Version, "stable", "")
		return 0
	case "check":
		return runUpdateCheck(cfg)
	case "yes":
		return runUpdateInstall(cfg)
	case "branch":
		if len(remainingArgs) == 0 {
			fmt.Fprintln(os.Stderr, "error: --update branch requires a channel: stable, beta, or devel")
			return 1
		}
		return runUpdateBranch(cfg, remainingArgs[0])
	case "":
		return runUpdateCheck(cfg)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown update command: %s\n", subcmd)
		fmt.Fprintln(os.Stderr, "Available: check, yes, branch {stable|beta|devel}")
		return 1
	}
}

func printUpdateHelp(version, branch, latest string) {
	if branch == "" {
		branch = "stable"
	}
	fmt.Println("Update management:")
	fmt.Println()
	fmt.Printf("%-38s - Check for available updates\n", "check")
	fmt.Println("                                        Compares current version with latest release")
	fmt.Printf("%-38s - Download and install update\n", "yes")
	fmt.Println("                                        Downloads latest release, replaces binary, restarts")
	fmt.Printf("%-38s - Switch server update branch (server mode only)\n", "branch <name>")
	fmt.Println("                                        stable - Stable releases (default)")
	fmt.Println("                                        beta   - Beta/preview releases")
	fmt.Println("                                        devel  - Devel builds (development)")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  cassocial --update check")
	fmt.Println("  cassocial --update yes")
	fmt.Println("  cassocial --update branch beta  # server mode only; clients follow their connected server")
	fmt.Println()
	fmt.Println("Current:")
	fmt.Printf("  Version:  %s\n", version)
	fmt.Printf("  Branch:   %s\n", branch)
	if latest == "" || latest == version {
		fmt.Println("  Latest:   not checked")
	} else {
		fmt.Printf("  Latest:   %s\n", latest)
	}
}

// runUpdateCheck checks GitHub for the latest release.
func runUpdateCheck(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: update check requires loaded configuration")
		return 1
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: could not open update state database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		fmt.Fprintf(os.Stderr, "error: could not initialize update state: %v\n", err)
		return 1
	}
	if err := server.CheckUpdateChannel(context.Background(), cfg, db, Version, false); err != nil {
		fmt.Fprintf(os.Stderr, "error: could not check for updates: %v\n", err)
		return 1
	}
	state, err := db.GetUpdateCheckState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: could not read update result: %v\n", err)
		return 1
	}
	if !state.Available {
		fmt.Printf("Current version: %s\nLatest release:  %s\n", state.CurrentVersion, state.LatestVersion)
		fmt.Println("You are running the latest version")
		return 0
	}
	fmt.Printf("Update available: %s → %s\n", state.CurrentVersion, state.LatestVersion)
	fmt.Println("Run --update yes to install the update")
	return 0
}

// runUpdateInstall downloads and replaces the current binary with the latest release.
func runUpdateInstall(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: update installation requires loaded configuration")
		return 1
	}
	if !canReplaceCurrentBinary() {
		fmt.Fprintln(os.Stderr, "error: refusing update because the current executable is not an owner-writable regular file")
		return 1
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine executable path:", err)
		return 1
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot resolve executable path: %v\n", err)
		return 1
	}
	if runtime.GOOS == "windows" && canReplaceCurrentBinary() {
		if err := recoverPendingUpdate(self, cfg.DataDir, Version, "", cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: Windows update recovery: %v\n", err)
			return 1
		}
	}
	return runUpdateInstallAt(cfg, self)
}

func runUpdateInstallAt(cfg *config.Config, self string) int {
	if _, err := os.Lstat(updatePendingPath(self)); err == nil {
		fmt.Fprintln(os.Stderr, "error: a server update is already pending")
		return 1
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "error: could not inspect pending update: %v\n", err)
		return 1
	}
	releases, err := fetchReleaseList()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: could not fetch release info: %v\n", err)
		return 1
	}
	records := make([]server.ReleaseRecord, 0, len(releases))
	for _, release := range releases {
		records = append(records, server.ReleaseRecord{TagName: release.TagName, Draft: release.Draft, Prerelease: release.Prerelease, PublishedAt: release.PublishedAt})
	}
	candidate, found, err := server.SelectRelease(records, cfg.Server.Update.Branch, 0, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: could not select release: %v\n", err)
		return 1
	}
	if !found || !server.ReleaseIsNewer(candidate, Version, records, server.BuildEpoch()) {
		fmt.Println("You are running the latest version")
		return 0
	}
	var release *githubReleaseListItem
	for index := range releases {
		if releases[index].TagName == candidate.TagName {
			release = &releases[index]
			break
		}
	}
	if release == nil {
		fmt.Fprintln(os.Stderr, "error: selected release metadata is unavailable")
		return 1
	}
	recordFailure := func(stage, reason string) {
		if err := recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": Version, "attempted_version": release.TagName, "failure_stage": stage, "reason": reason}, true); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not report update failure: %v\n", err)
		}
	}

	// Build expected asset name for this platform
	assetName := fmt.Sprintf("cassocial-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}

	var downloadURL, checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			downloadURL = asset.BrowserDownloadURL
		}
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
		}
	}

	if downloadURL == "" || checksumURL == "" {
		recordFailure("download", "release_asset_missing")
		fmt.Fprintf(os.Stderr, "error: release %s is missing the binary or sha256.txt asset\n", release.TagName)
		return 1
	}

	fmt.Printf("Downloading %s...\n", assetName)

	// Download to temp file
	checksum, err := fetchReleaseChecksum(checksumURL, assetName)
	if err != nil {
		recordFailure("verification", "checksum_unavailable")
		fmt.Fprintf(os.Stderr, "error: checksum verification setup failed: %v\n", err)
		return 1
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(self), ".cassocial-update-*")
	if err != nil {
		recordFailure("download", "temporary_file_unavailable")
		fmt.Fprintf(os.Stderr, "error: cannot create update file beside executable: %v\n", err)
		return 1
	}
	tmpPath := tmpFile.Name()
	if err := downloadToFile(downloadURL, tmpFile); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		recordFailure("download", "download_failed")
		fmt.Fprintf(os.Stderr, "error: download failed: %v\n", err)
		return 1
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		recordFailure("download", "download_close_failed")
		fmt.Fprintf(os.Stderr, "error: cannot close update file: %v\n", err)
		return 1
	}
	if err := verifyFileSHA256(tmpPath, checksum); err != nil {
		_ = os.Remove(tmpPath)
		recordFailure("verification", "checksum_mismatch")
		fmt.Fprintf(os.Stderr, "error: downloaded binary failed checksum verification: %v\n", err)
		return 1
	}

	// Make executable
	if err := os.Chmod(tmpPath, 0755); err != nil {
		_ = os.Remove(tmpPath)
		recordFailure("replacement", "permission_update_failed")
		fmt.Fprintf(os.Stderr, "error: failed to make binary executable: %v\n", err)
		return 1
	}
	if runtime.GOOS == "windows" {
		var installErr error
		if platformIsElevated() {
			installErr = installWindowsServerUpdate(cfg, self, tmpPath, cfg.DataDir, Version, release.TagName)
		} else {
			installErr = installWindowsUserUpdate(cfg, self, tmpPath, cfg.DataDir, Version, release.TagName)
		}
		if installErr != nil {
			_ = os.Remove(tmpPath)
			fmt.Fprintf(os.Stderr, "error: Windows server update failed: %v\n", installErr)
			return 1
		}
		fmt.Printf("Updated to %s and verified service readiness.\n", release.TagName)
		return 0
	}
	if err := stageManualUpdate(cfg, tmpPath, release.TagName, checksum); err != nil {
		_ = os.Remove(tmpPath)
		recordFailure("staging", "manual_stage_failed")
		fmt.Fprintf(os.Stderr, "error: failed to stage update: %v\n", err)
		return 1
	}
	_ = os.Remove(tmpPath)
	if err := recordUpdateEvent(cfg, "update.staged", map[string]string{"version": release.TagName}, false); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not record staged update: %v\n", err)
	}
	if isGoTestProcess() {
		fmt.Printf("Update %s is staged for the next service start.\n", release.TagName)
		return 0
	}
	if rc := handleService("restart", cfg); rc != 0 {
		fmt.Printf("Update %s is staged. Restart the service to apply it.\n", release.TagName)
		return 0
	}
	if waitForUpdateReady(cfg.DataDir, release.TagName, 60*time.Second) {
		if err := recoverPendingUpdate(self, cfg.DataDir, release.TagName, "", cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: could not finalize updated server: %v\n", err)
			return 1
		}
		fmt.Printf("Updated to %s and verified server readiness.\n", release.TagName)
		return 0
	}
	_ = handleService("restart", cfg)
	recordFailure("readiness", "startup_timeout")
	fmt.Fprintf(os.Stderr, "error: updated server %s did not become ready within 60 seconds\n", release.TagName)
	return 1
}

// runUpdateBranch sets the update channel preference.
func runUpdateBranch(cfg *config.Config, channel string) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: server update configuration is unavailable")
		return 1
	}
	canonical, err := config.NormalizeUpdateBranch(channel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: unknown channel: %s (use stable, beta, or devel)\n", channel)
		return 1
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: could not connect to the configured database")
		return 1
	}
	defer func() {
		if err := db.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not close database connection: %v\n", err)
		}
	}()
	server.BindClusterConfigWriter(cfg, db)
	cfg.Server.Update.Branch = canonical
	if err := cfg.SaveMaintenanceArea(); err != nil {
		fmt.Fprintf(os.Stderr, "error: could not save update channel: %v\n", err)
		return 1
	}
	fmt.Printf("Server update channel set to: %s\n", canonical)
	return 0
}

func fetchReleaseList() ([]githubReleaseListItem, error) {
	req, err := http.NewRequest(http.MethodGet, githubReleaseListAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cassocial/"+Version)
	resp, err := updateMetadataHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned %s", resp.Status)
	}
	var releases []githubReleaseListItem
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode release metadata: %w", err)
	}
	return releases, nil
}

func fetchReleaseChecksum(checksumURL, assetName string) (string, error) {
	parsed, err := url.Parse(checksumURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("checksum URL must use HTTPS")
	}
	request, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", "cassocial/"+Version)
	response, err := updateMetadataHTTPClient.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum download returned %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return parseReleaseChecksum(string(body), assetName)
}

func parseReleaseChecksum(body, assetName string) (string, error) {
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName {
			decoded, err := hex.DecodeString(fields[0])
			if err != nil || len(decoded) != sha256.Size {
				return "", fmt.Errorf("invalid checksum for %s", assetName)
			}
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("sha256.txt has no entry for %s", assetName)
}

func verifyFileSHA256(path, expected string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != strings.ToLower(expected) {
		return fmt.Errorf("SHA-256 does not match release checksum")
	}
	return nil
}

// downloadFile downloads a URL to a local file.
func downloadFile(url, dest string) error {
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	copyErr := downloadToFile(url, f)
	closeErr := f.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(dest)
		return err
	}
	return nil
}

func downloadToFile(downloadURL string, file *os.File) error {
	parsed, err := url.Parse(downloadURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("download URL must use HTTPS")
	}
	resp, err := updateDownloadHTTPClient.Get(parsed.String())
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download request returned %s", resp.Status)
	}

	_, copyErr := io.Copy(file, resp.Body)
	syncErr := file.Sync()
	return errors.Join(copyErr, syncErr)
}
