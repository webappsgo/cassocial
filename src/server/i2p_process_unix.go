//go:build darwin || freebsd

package server

import (
	"os/exec"
	"syscall"
	"time"
)

func setParentDeathSignal(*exec.Cmd) {}

func stopI2PD(cmd *exec.Cmd, exited <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-exited
	}
}
