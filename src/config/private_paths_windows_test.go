//go:build windows

package config

import (
	"os"
	"reflect"
	"testing"
)

func TestProtectWindowsPrivatePathReplacesACLAndRemovesInheritance(t *testing.T) {
	original := runPrivatePathICACLS
	t.Cleanup(func() { runPrivatePathICACLS = original })
	type call struct {
		path string
		args []string
	}
	var calls []call
	runPrivatePathICACLS = func(path string, args ...string) error {
		calls = append(calls, call{path: path, args: append([]string(nil), args...)})
		return nil
	}
	if err := protectWindowsPrivatePath(`C:\ProgramData\webappsgo\cassocial\ssl`, true, `NT SERVICE\cassocial`); err != nil {
		t.Fatalf("protect directory ACL: %v", err)
	}
	if err := protectWindowsPrivatePath(`C:\ProgramData\webappsgo\cassocial\secrets.yml`, false, `NT SERVICE\cassocial`); err != nil {
		t.Fatalf("protect file ACL: %v", err)
	}
	want := []call{
		{path: `C:\ProgramData\webappsgo\cassocial\ssl`, args: []string{"/setowner", `NT SERVICE\cassocial`}},
		{path: `C:\ProgramData\webappsgo\cassocial\ssl`, args: []string{"/reset"}},
		{path: `C:\ProgramData\webappsgo\cassocial\ssl`, args: []string{"/inheritance:r", "/grant:r", `NT SERVICE\cassocial:(OI)(CI)F`, `NT AUTHORITY\SYSTEM:(OI)(CI)F`, `BUILTIN\Administrators:(OI)(CI)F`}},
		{path: `C:\ProgramData\webappsgo\cassocial\secrets.yml`, args: []string{"/setowner", `NT SERVICE\cassocial`}},
		{path: `C:\ProgramData\webappsgo\cassocial\secrets.yml`, args: []string{"/reset"}},
		{path: `C:\ProgramData\webappsgo\cassocial\secrets.yml`, args: []string{"/inheritance:r", "/grant:r", `NT SERVICE\cassocial:F`, `NT AUTHORITY\SYSTEM:F`, `BUILTIN\Administrators:F`}},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("icacls calls = %#v, want %#v", calls, want)
	}
}

func TestWindowsACLPrivateFallbackRejectsOtherPrincipals(t *testing.T) {
	withSafePrivateACLIdentity(t)
	original := readPrivatePathACL
	t.Cleanup(func() { readPrivatePathACL = original })
	readPrivatePathACL = func(string) (string, error) {
		return "C:\\safe\\file.yml\n  NT SERVICE\\cassocial:(F)\n  NT AUTHORITY\\SYSTEM:(F)\n  BUILTIN\\Administrators:(F)\n", nil
	}
	safe, err := windowsACLIsPrivate(`C:\safe\file.yml`, `NT SERVICE\cassocial`)
	if err != nil || !safe {
		t.Fatalf("safe ACL = %v, %v; want true, nil", safe, err)
	}
	for _, rights := range []string{"(R)", "(RX)", "(R,W)", "(R,D)"} {
		readPrivatePathACL = func(string) (string, error) {
			return "C:\\unsafe\\file.yml\n  BUILTIN\\Users:" + rights + "\n", nil
		}
		safe, err = windowsACLIsPrivate(`C:\unsafe\file.yml`, `NT SERVICE\cassocial`)
		if err != nil || safe {
			t.Fatalf("non-private ACL %s = %v, %v; want false, nil", rights, safe, err)
		}
	}
	readPrivatePathACL = func(string) (string, error) { return "C:\\unsafe\\file.yml\n", nil }
	if safe, err := windowsACLIsPrivate(`C:\unsafe\file.yml`, `NT SERVICE\cassocial`); err == nil || safe {
		t.Fatalf("unparseable ACL = %v, %v; want false and an error", safe, err)
	}
	readPrivatePathACL = func(string) (string, error) {
		return "path\n  NT SERVICE\\cassocial:(F)\n  NT AUTHORITY\\SYSTEM:(F)\n  BUILTIN\\Administrators:(F)\n", nil
	}
	readPrivatePathOwnerSID = func(string) (string, error) { return "S-1-5-21-untrusted", nil }
	if safe, err := windowsACLIsPrivate(`C:\unsafe\file.yml`, `NT SERVICE\cassocial`); err != nil || safe {
		t.Fatalf("untrusted ACL owner = %v, %v; want false, nil", safe, err)
	}
}

func TestWindowsReadOnlyDropInSymlinkIsNeverChanged(t *testing.T) {
	withSafePrivateACLIdentity(t)
	originalService := isWindowsServiceContext
	originalACL := readPrivatePathACL
	originalICACLS := runPrivatePathICACLS
	t.Cleanup(func() {
		isWindowsServiceContext = originalService
		readPrivatePathACL = originalACL
		runPrivatePathICACLS = originalICACLS
	})
	isWindowsServiceContext = func() (bool, error) { return true, nil }
	readPrivatePathACL = func(string) (string, error) { return "path\n  BUILTIN\\Users:(RX)\n", nil }
	var changed bool
	runPrivatePathICACLS = func(string, ...string) error { changed = true; return nil }
	ignore, err := prepareConfigDropInFile(`C:\outside\source.yml`, true)
	if err == nil || !ignore || changed {
		t.Fatalf("prepare symlink = ignore %v, err %v, changed %v; want true, error, false", ignore, err, changed)
	}
}

func TestEnforceWindowsPrivateACLAllowsReadOnlySafeACL(t *testing.T) {
	withSafePrivateACLIdentity(t)
	originalICACLS := runPrivatePathICACLS
	originalACL := readPrivatePathACL
	t.Cleanup(func() {
		runPrivatePathICACLS = originalICACLS
		readPrivatePathACL = originalACL
	})
	runPrivatePathICACLS = func(string, ...string) error { return os.ErrPermission }
	readPrivatePathACL = func(string) (string, error) {
		return "path\n  NT SERVICE\\cassocial:(F)\n  NT AUTHORITY\\SYSTEM:(F)\n  BUILTIN\\Administrators:(F)\n", nil
	}
	if err := enforceWindowsPrivateACL(`C:\readonly\server.yml`, false, `NT SERVICE\cassocial`); err != nil {
		t.Fatalf("safe read-only ACL rejected: %v", err)
	}
}

func withSafePrivateACLIdentity(t *testing.T) {
	t.Helper()
	originalOwner := readPrivatePathOwnerSID
	originalLookup := lookupPrivateServiceSID
	readPrivatePathOwnerSID = func(string) (string, error) { return "S-1-5-80-cassocial", nil }
	lookupPrivateServiceSID = func(string) (string, error) { return "S-1-5-80-cassocial", nil }
	t.Cleanup(func() {
		readPrivatePathOwnerSID = originalOwner
		lookupPrivateServiceSID = originalLookup
	})
}
