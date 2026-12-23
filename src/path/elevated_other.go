//go:build !windows

package path

func windowsIsElevated() bool { return false }
