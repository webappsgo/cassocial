//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var platformServiceMode bool

var platformServiceSignals chan os.Signal

func windowsServiceActive() bool { return platformServiceMode }

func platformIsElevated() bool {
	token := windows.GetCurrentProcessToken()
	return token.IsElevated()
}

func runAsPlatformService(args []string) (bool, int) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false, 0
	}
	if err := svc.Run(appPaths.InternalName(), &windowsService{args: args}); err != nil {
		fmt.Fprintf(os.Stderr, "error: Windows service failed: %v\n", err)
		return true, 1
	}
	return true, 0
}

type windowsService struct {
	args []string
}

func (service *windowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}
	platformServiceMode = true
	platformServiceSignals = make(chan os.Signal, 1)
	finished := make(chan int, 1)
	go func() { finished <- run(service.args) }()
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-finished:
			statuses <- svc.Status{State: svc.StopPending}
			return false, uint32(code)
		case request, ok := <-requests:
			if !ok {
				statuses <- svc.Status{State: svc.StopPending}
				platformServiceSignals <- os.Interrupt
				code := <-finished
				return false, uint32(code)
			}
			if request.Cmd != svc.Stop && request.Cmd != svc.Shutdown {
				continue
			}
			statuses <- svc.Status{State: svc.StopPending}
			platformServiceSignals <- os.Interrupt
			code := <-finished
			return false, uint32(code)
		}
	}
}

func handlePlatformService(action string, cfg *config.Config) int {
	if action == "--install" {
		return installWindowsService(cfg)
	}
	if action == "--uninstall" {
		return uninstallWindowsService(cfg)
	}
	if action == "--disable" {
		return disableWindowsService()
	}
	if action == "--help" {
		fmt.Println("Service commands: start, stop, restart, reload, --install, --disable, --uninstall")
		return 0
	}
	if !platformIsElevated() {
		return runWindowsTaskAction(action)
	}
	if action == "reload" {
		action = "restart"
	}
	if platformIsElevated() && (action == "start" || action == "restart") && cfg != nil {
		binary, err := os.Executable()
		if err == nil {
			binary, err = filepath.EvalSymlinks(binary)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: resolve binary for update recovery: %v\n", err)
			return 1
		}
		if err := recoverPendingUpdate(binary, cfg.DataDir, Version, "", cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: recover pending Windows update: %v\n", err)
			return 1
		}
	}
	if action == "restart" {
		if rc := runPlatformCommand("sc.exe", "stop", appPaths.InternalName()); rc != 0 {
			return rc
		}
		return runPlatformCommand("sc.exe", "start", appPaths.InternalName())
	}
	if action == "status" {
		return runPlatformCommand("sc.exe", "query", appPaths.InternalName())
	}
	if action == "start" || action == "stop" {
		return runPlatformCommand("sc.exe", action, appPaths.InternalName())
	}
	fmt.Fprintf(os.Stderr, "error: unknown Windows service action %q\n", action)
	return 1
}

func installWindowsService(cfg *config.Config) int {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "error: service installation requires loaded configuration")
		return 1
	}
	binary, err := resolveServiceBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot determine service binary: %v\n", err)
		return 1
	}
	arguments := []string{"--mode", "production", "--config", cfg.ConfigDir, "--data", cfg.DataDir, "--cache", cfg.CacheDir, "--log", cfg.LogDir, "--backup", cfg.BackupDir}
	if platformIsElevated() {
		if err := prepareWindowsServiceDirectories(cfg, appPaths.InternalName()); err != nil {
			fmt.Fprintf(os.Stderr, "error: prepare Windows service directories: %v\n", err)
			return 1
		}
		manager, err := mgr.Connect()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: connect to Windows Service Control Manager: %v\n", err)
			return 1
		}
		defer manager.Disconnect()
		service, err := manager.CreateService(appPaths.InternalName(), binary, mgr.Config{
			DisplayName:      "Cassocial",
			Description:      "Cassocial service",
			StartType:        mgr.StartAutomatic,
			ServiceStartName: "NT SERVICE\\" + appPaths.InternalName(),
			SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		}, arguments...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: create Windows service: %v\n", err)
			return 1
		}
		defer service.Close()
		if err := service.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "error: start Windows service: %v\n", err)
			return 1
		}
		fmt.Printf("Windows service installed and started as NT SERVICE\\%s\n", appPaths.InternalName())
		return 0
	}
	command := windowsTaskCommand(binary, arguments)
	if rc := runPlatformCommand("schtasks.exe", "/Create", "/F", "/SC", "ONLOGON", "/TN", appPaths.InternalName(), "/TR", command); rc != 0 {
		return rc
	}
	if rc := runPlatformCommand("schtasks.exe", "/Run", "/TN", appPaths.InternalName()); rc != 0 {
		return rc
	}
	fmt.Printf("Windows logon task installed and started: %s\n", appPaths.InternalName())
	return 0
}

func prepareWindowsServiceDirectories(cfg *config.Config, serviceName string) error {
	for _, dir := range []string{cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir} {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create %q: %w", dir, err)
		}
		account := "NT SERVICE\\" + serviceName + ":(OI)(CI)F"
		if rc := runPlatformCommand("icacls.exe", dir, "/grant", account); rc != 0 {
			return fmt.Errorf("grant service access to %q", dir)
		}
	}
	return nil
}

func windowsTaskCommand(binary string, args []string) string {
	parts := []string{syscall.EscapeArg(binary)}
	for _, arg := range args {
		parts = append(parts, syscall.EscapeArg(arg))
	}
	return strings.Join(parts, " ")
}

func runWindowsTaskAction(action string) int {
	task := appPaths.InternalName()
	switch action {
	case "start", "restart", "reload":
		if action == "restart" || action == "reload" {
			_ = runPlatformCommand("schtasks.exe", "/End", "/TN", task)
		}
		return runPlatformCommand("schtasks.exe", "/Run", "/TN", task)
	case "stop":
		return runPlatformCommand("schtasks.exe", "/End", "/TN", task)
	case "status":
		return runPlatformCommand("schtasks.exe", "/Query", "/TN", task)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown Windows task action %q\n", action)
		return 1
	}
}

func disableWindowsService() int {
	if !platformIsElevated() {
		if rc := runPlatformCommand("schtasks.exe", "/End", "/TN", appPaths.InternalName()); rc != 0 {
			return rc
		}
		return runPlatformCommand("schtasks.exe", "/Change", "/TN", appPaths.InternalName(), "/DISABLE")
	}
	if rc := runPlatformCommand("sc.exe", "stop", appPaths.InternalName()); rc != 0 {
		return rc
	}
	return runPlatformCommand("sc.exe", "config", appPaths.InternalName(), "start=", "disabled")
}

func uninstallWindowsService(cfg *config.Config) int {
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
	if platformIsElevated() {
		if rc := runPlatformCommand("sc.exe", "stop", appPaths.InternalName()); rc != 0 {
			return rc
		}
		if rc := runPlatformCommand("sc.exe", "delete", appPaths.InternalName()); rc != 0 {
			return rc
		}
	} else if rc := runPlatformCommand("schtasks.exe", "/Delete", "/F", "/TN", appPaths.InternalName()); rc != 0 {
		return rc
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
	self, _ := os.Executable()
	fmt.Printf("Service uninstalled. Delete binary manually: del %s\n", self)
	return 0
}

func runPlatformCommand(name string, args ...string) int {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s %s failed: %v\n", name, strings.Join(args, " "), err)
		return 1
	}
	return 0
}
