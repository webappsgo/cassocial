//go:build windows

package path

import "golang.org/x/sys/windows"

func windowsIsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
