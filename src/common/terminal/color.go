package terminal

import (
	"os"

	"golang.org/x/term"
)

func ColorEnabled(forceColor, configuredColor *bool) bool {
	return ColorEnabledFor(forceColor, configuredColor, os.Getenv("NO_COLOR"), os.Getenv("TERM"), term.IsTerminal(int(os.Stdout.Fd())))
}

func ColorEnabledFor(forceColor, configuredColor *bool, noColor, terminalType string, stdoutIsTerminal bool) bool {
	if !stdoutIsTerminal {
		return false
	}
	if noColor != "" {
		return false
	}
	if forceColor != nil {
		return *forceColor
	}
	if terminalType == "dumb" {
		return false
	}
	if configuredColor != nil {
		return *configuredColor
	}
	if noColor != "" {
		return false
	}
	return true
}
