package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type remoteHTTPError struct{ statusCode int }

func (err remoteHTTPError) Error() string {
	return fmt.Sprintf("remote source returned HTTP %d", err.statusCode)
}

func (err remoteHTTPError) StatusCode() int { return err.statusCode }

func remoteSourceStatusPath(dataDir, sourceID string) (string, error) {
	if sourceID == "" {
		return "", errors.New("remote source id is required")
	}
	for _, char := range sourceID {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' {
			return "", errors.New("invalid remote source id")
		}
	}
	return filepath.Join(dataDir, "security", "source-health", sourceID+".gone"), nil
}

func markRemoteSourceGone(dataDir, sourceID string, status int) error {
	if status != 404 && status != 410 {
		return fmt.Errorf("HTTP %d is not a permanent gone status", status)
	}
	path, err := remoteSourceStatusPath(dataDir, sourceID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create remote source status directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(status)+"\n"), 0600); err != nil {
		return fmt.Errorf("write remote source status: %w", err)
	}
	return nil
}

func remoteSourceGone(dataDir, sourceID string) (bool, error) {
	path, err := remoteSourceStatusPath(dataDir, sourceID)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read remote source status: %w", err)
	}
	status, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || status != 404 && status != 410 {
		return false, fmt.Errorf("invalid remote source status for %s", sourceID)
	}
	return true, nil
}

func clearRemoteSourceGone(dataDir, sourceID string) error {
	path, err := remoteSourceStatusPath(dataDir, sourceID)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear remote source status: %w", err)
	}
	return nil
}

func remoteSourceHealthChecks(dataDir string) map[string]string {
	checks := publicIPSourceHealth(dataDir)
	if dataDir == "" {
		return checks
	}
	gone, err := remoteSourceGone(dataDir, "server_release_api")
	if err != nil || gone {
		checks["server_release_api"] = "error"
	}
	return checks
}
