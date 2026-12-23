//go:build windows || (!linux && !darwin && !freebsd)

package server

import (
	"os/exec"
	"time"
)

func setParentDeathSignal(*exec.Cmd) {}

func stopI2PD(cmd *exec.Cmd, exited <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
	}
}
