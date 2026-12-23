//go:build !windows
// +build !windows

package signal

import (
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// setupSignalHandler configures graceful shutdown (Unix).
// It returns a stop function that unregisters the handler and stops the goroutine.
func setupSignalHandler(server *http.Server, pidFile string) func() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan,
		syscall.SIGTERM,
		syscall.SIGINT,
		syscall.SIGQUIT,
		syscall.SIGUSR1,
		syscall.SIGUSR2,
	)

	// Handle SIGRTMIN+3 (Docker STOPSIGNAL) - signal 37
	signal.Notify(sigChan, syscall.Signal(37))

	// Ignore SIGHUP - config reloads automatically via file watcher
	signal.Ignore(syscall.SIGHUP)

	go func() {
		for sig := range sigChan {
			switch sig {
			case syscall.SIGUSR1:
				log.Println("Received SIGUSR1, reopening logs...")
				reopenLogs()

			case syscall.SIGUSR2:
				log.Println("Received SIGUSR2, dumping status...")
				dumpStatus()

			default:
				log.Printf("Received %v, starting graceful shutdown...", sig)
				gracefulShutdown(server, pidFile)
			}
		}
	}()

	return func() {
		signal.Stop(sigChan)
		close(sigChan)
	}
}

// findProcessFn is the function used to locate a process by PID.
// Tests may replace it to inject a find error.
var findProcessFn = os.FindProcess

// killProcess sends signal to process (Unix)
func killProcess(pid int, graceful bool) error {
	process, err := findProcessFn(pid)
	if err != nil {
		return err
	}
	if graceful {
		return processSignalFn(process, syscall.SIGTERM)
	}
	return processSignalFn(process, syscall.SIGKILL)
}

// stopChildProcesses sends SIGTERM to children, SIGKILL after timeout (Unix)
func stopChildProcesses(timeout time.Duration) {
	for _, pid := range getChildPIDs() {
		process, err := findProcessFn(pid)
		if err != nil {
			continue
		}

		// Send SIGTERM (graceful)
		_ = process.Signal(syscall.SIGTERM)
	}

	// Wait with timeout, then SIGKILL
	deadline := time.Now().Add(timeout)
	for _, pid := range getChildPIDs() {
		process, err := findProcessFn(pid)
		if err != nil {
			continue
		}
		for time.Now().Before(deadline) {
			if err := process.Signal(syscall.Signal(0)); err != nil {
				// Process exited
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		// Force kill if still running
		_ = process.Signal(syscall.SIGKILL)
	}
}
