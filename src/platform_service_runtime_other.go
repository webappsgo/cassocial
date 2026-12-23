//go:build !windows

package main

import "os"

var platformServiceMode bool

var platformServiceSignals <-chan os.Signal

func runAsPlatformService([]string) (bool, int) { return false, 0 }
