//go:build windows

package terminal

import "time"

func watchTerminalSize() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		updateTerminalSize()
	}
}
