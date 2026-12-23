//go:build linux

package main

import (
	"fmt"
	"os"

	"github.com/webappsgo/cassocial/src/config"
)

func windowsServiceActive() bool { return false }

func platformIsElevated() bool { return os.Geteuid() == 0 }

func handlePlatformService(_ string, _ *config.Config) int {
	fmt.Fprintln(os.Stderr, "error: platform service dispatch is unavailable on Linux")
	return 1
}
