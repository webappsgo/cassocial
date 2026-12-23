// Package svcmgr dispatches service lifecycle commands independently of
// application startup and owns the common service command contract.
package svcmgr

import (
	"fmt"
	"io"
)

// Operations contains application-specific service file and platform actions.
type Operations struct {
	Install   func() int
	Uninstall func() int
	Disable   func() int
	Action    func(string) int
}

// Dispatch validates and executes one immediate-exit service command.
func Dispatch(action string, operations Operations, stdout, stderr io.Writer) int {
	switch action {
	case "--help":
		if _, err := fmt.Fprintln(stdout, "Service commands: start, stop, restart, reload, --install, --uninstall, --disable, --help"); err != nil {
			return 1
		}
		if _, err := fmt.Fprintln(stdout, "\nExit Codes (0 success, 1 error, 2 usage; codes above 2 this command can return):\n69  service unavailable              77  permission denied"); err != nil {
			return 1
		}
		return 0
	case "--install":
		return invoke(operations.Install)
	case "--uninstall":
		return invoke(operations.Uninstall)
	case "--disable":
		return invoke(operations.Disable)
	case "start", "stop", "restart", "reload":
		if operations.Action == nil {
			if _, err := fmt.Fprintf(stderr, "error: service action %q is unavailable\n", action); err != nil {
				return 1
			}
			return 1
		}
		return operations.Action(action)
	default:
		if _, err := fmt.Fprintf(stderr, "error: unknown service command: %s\n", action); err != nil {
			return 1
		}
		if _, err := fmt.Fprintln(stderr, "Available: start, stop, restart, reload, --install, --uninstall, --disable, --help"); err != nil {
			return 1
		}
		return 1
	}
}

func invoke(operation func() int) int {
	if operation == nil {
		return 1
	}
	return operation()
}
