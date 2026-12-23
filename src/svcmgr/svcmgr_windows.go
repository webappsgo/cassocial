//go:build windows

package svcmgr

// DetectLinuxManager is unavailable on Windows.
func DetectLinuxManager() string { return "" }

// S6ScanDirectory is unavailable on Windows.
func S6ScanDirectory() string { return "" }

// LinuxPaths contains package-specific service locations needed by init systems.
type LinuxPaths struct {
	SysVScript string
	RunitLink  string
}

// RunLinuxAction is unavailable on Windows.
func RunLinuxAction(string, string, string, bool, LinuxPaths) int { return 1 }

// DisableLinuxService is unavailable on Windows.
func DisableLinuxService(string, string, bool, LinuxPaths) int { return 1 }

// SystemctlArgs preserves arguments on Windows for cross-platform callers.
func SystemctlArgs(_ bool, args ...string) []string { return append([]string(nil), args...) }
