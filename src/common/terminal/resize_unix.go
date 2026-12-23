//go:build !windows

package terminal

import (
	"os"
	"os/signal"
	"syscall"
)

func watchTerminalSize() {
	resized := make(chan os.Signal, 1)
	signal.Notify(resized, syscall.SIGWINCH)
	defer signal.Stop(resized)
	for range resized {
		updateTerminalSize()
	}
}
