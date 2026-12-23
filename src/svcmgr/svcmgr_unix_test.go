//go:build !windows

package svcmgr

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/tests/testutil"
)

func TestDetectLinuxManager(t *testing.T) {
	originalStat, originalLookPath, originalReadDir, originalReadFile, originalProcDir := linuxStatPath, linuxLookPath, linuxReadDir, linuxReadFile, linuxProcDir
	t.Cleanup(func() {
		linuxStatPath, linuxLookPath, linuxReadDir, linuxReadFile, linuxProcDir = originalStat, originalLookPath, originalReadDir, originalReadFile, originalProcDir
	})
	statPaths := map[string]bool{}
	commands := map[string]bool{}
	linuxStatPath = func(path string) (os.FileInfo, error) {
		if statPaths[path] {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	linuxLookPath = func(command string) (string, error) {
		if commands[command] {
			return "/fake/" + command, nil
		}
		return "", os.ErrNotExist
	}

	statPaths["/run/systemd/system"] = true
	if got := DetectLinuxManager(); got != "systemd" {
		t.Fatalf("systemd detection = %q", got)
	}
	clear(statPaths)
	statPaths["/sbin/openrc-run"], statPaths["/run/openrc"] = true, true
	if got := DetectLinuxManager(); got != "openrc" {
		t.Fatalf("OpenRC detection = %q", got)
	}
	clear(statPaths)
	statPaths["/etc/runit"] = true
	if got := DetectLinuxManager(); got != "runit" {
		t.Fatalf("runit directory detection = %q", got)
	}
	clear(statPaths)
	commands["sv"] = true
	if got := DetectLinuxManager(); got != "runit" {
		t.Fatalf("runit command detection = %q", got)
	}
	clear(commands)
	statPaths["/etc/init.d"] = true
	commands["update-rc.d"] = true
	if got := DetectLinuxManager(); got != "sysv" {
		t.Fatalf("update-rc.d detection = %q", got)
	}
	clear(commands)
	commands["chkconfig"] = true
	if got := DetectLinuxManager(); got != "sysv" {
		t.Fatalf("chkconfig detection = %q", got)
	}
	clear(statPaths)
	clear(commands)
	if got := DetectLinuxManager(); got != "" {
		t.Fatalf("no-manager detection = %q, want empty", got)
	}

	proc := t.TempDir()
	if err := os.Mkdir(filepath.Join(proc, "123"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "123", "cmdline"), []byte("/usr/bin/s6-svscan\x00/run/service\x00"), 0600); err != nil {
		t.Fatal(err)
	}
	linuxProcDir = proc
	commands["s6-svc"] = true
	if got := DetectLinuxManager(); got != "s6" {
		t.Fatalf("s6 detection = %q", got)
	}
	if got := S6ScanDirectory(); got != "/run/service" {
		t.Fatalf("s6 scan directory = %q", got)
	}
	if err := os.WriteFile(filepath.Join(proc, "123", "cmdline"), []byte("/usr/bin/s6-svscan\x00"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := S6ScanDirectory(); got != "/run/service" {
		t.Fatalf("default s6 scan directory = %q", got)
	}
}

func TestRunLinuxActionDispatchesInitCommands(t *testing.T) {
	runDir := testutil.ProjectRunDir(t)
	binDir := filepath.Join(runDir, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(runDir, "args")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SVCMGR_RECORD_FILE", record)
	for _, command := range []string{"systemctl", "rc-update", "rc-service", "sv", "s6-svc", "sysv-script"} {
		writeFakeServiceCommand(t, filepath.Join(binDir, command))
	}
	originalProcDir := linuxProcDir
	linuxProcDir = t.TempDir()
	t.Cleanup(func() { linuxProcDir = originalProcDir })

	tests := []struct {
		name     string
		manager  string
		action   string
		userMode bool
		paths    LinuxPaths
		wantArgs []string
		wantCode int
	}{
		{name: "systemd user restart", manager: "systemd", action: "restart", userMode: true, wantArgs: []string{"--user", "restart", "cassocial"}},
		{name: "openrc enable", manager: "openrc", action: "enable", wantArgs: []string{"add", "cassocial", "default"}},
		{name: "openrc stop", manager: "openrc", action: "stop", wantArgs: []string{"cassocial", "stop"}},
		{name: "sysv reload", manager: "sysv", action: "reload", paths: LinuxPaths{SysVScript: filepath.Join(binDir, "sysv-script")}, wantArgs: []string{"restart"}},
		{name: "runit restart", manager: "runit", action: "restart", paths: LinuxPaths{RunitLink: "/run/service/cassocial"}, wantArgs: []string{"restart", "/run/service/cassocial"}},
		{name: "s6 start", manager: "s6", action: "start", wantArgs: []string{"-u", "cassocial"}},
		{name: "unsupported s6", manager: "s6", action: "reload", wantCode: 1},
		{name: "unknown manager", manager: "unknown", action: "start", wantCode: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_ = os.Remove(record)
			code := RunLinuxAction(test.manager, test.action, "cassocial", test.userMode, test.paths)
			if code != test.wantCode {
				t.Fatalf("RunLinuxAction() = %d, want %d", code, test.wantCode)
			}
			if test.wantArgs == nil {
				if _, err := os.Stat(record); !os.IsNotExist(err) {
					t.Fatalf("unsupported action unexpectedly invoked a command: %v", err)
				}
				return
			}
			data, err := os.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Fields(string(data))
			if !reflect.DeepEqual(got, test.wantArgs) {
				t.Fatalf("command args = %#v, want %#v", got, test.wantArgs)
			}
		})
	}
	t.Setenv("SVCMGR_EXIT_CODE", "7")
	if code := RunLinuxAction("systemd", "start", "cassocial", false, LinuxPaths{}); code != 1 {
		t.Errorf("failed systemctl command = %d, want 1", code)
	}
}

func TestDisableLinuxService(t *testing.T) {
	runDir := testutil.ProjectRunDir(t)
	binDir := filepath.Join(runDir, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(runDir, "args")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SVCMGR_RECORD_FILE", record)
	for _, command := range []string{"systemctl", "rc-update", "rc-service", "sv"} {
		writeFakeServiceCommand(t, filepath.Join(binDir, command))
	}
	if code := DisableLinuxService("systemd", "cassocial", true, LinuxPaths{}); code != 0 {
		t.Fatalf("DisableLinuxService(systemd) = %d", code)
	}
	data, err := os.ReadFile(record)
	if err != nil || strings.Fields(string(data))[0] != "--user" {
		t.Fatalf("systemd disable args = %q, %v", data, err)
	}
	_ = os.Remove(record)
	if code := DisableLinuxService("openrc", "cassocial", false, LinuxPaths{}); code != 0 {
		t.Fatalf("DisableLinuxService(openrc) = %d", code)
	}
	data, err = os.ReadFile(record)
	if err != nil || strings.Join(strings.Fields(string(data)), " ") != "del cassocial default" {
		t.Fatalf("OpenRC disable args = %q, %v", data, err)
	}
	service := filepath.Join(t.TempDir(), "service")
	if err := os.WriteFile(service, []byte("service"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "service-link")
	if err := os.Symlink(service, link); err != nil {
		t.Fatal(err)
	}
	if code := DisableLinuxService("runit", "cassocial", false, LinuxPaths{RunitLink: link}); code != 0 {
		t.Fatalf("DisableLinuxService(runit) = %d", code)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("runit link still exists after disable: %v", err)
	}
	if code := DisableLinuxService("unknown", "cassocial", false, LinuxPaths{}); code != 1 {
		t.Errorf("unknown service manager disable = %d, want 1", code)
	}
}

func writeFakeServiceCommand(t *testing.T, path string) {
	t.Helper()
	script := "#!/bin/sh\nset -u\nprintf '%s\\n' \"$@\" > \"$SVCMGR_RECORD_FILE\"\nexit \"${SVCMGR_EXIT_CODE:-0}\"\n"
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}
