//go:build !linux && !windows

package main

import "os"

func platformIsElevated() bool { return os.Geteuid() == 0 }
