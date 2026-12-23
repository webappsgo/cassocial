package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type persistedStartupMaintenance struct {
	Reason  string    `json:"reason"`
	Since   time.Time `json:"since"`
	Entered bool      `json:"entered"`
	Exited  bool      `json:"exited"`
}

func startupMaintenanceStatePath(cfg *config.Config) (string, error) {
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" {
		return "", errors.New("maintenance state data directory is unavailable")
	}
	return filepath.Join(cfg.DataDir, "maintenance-state.json"), nil
}

func loadStartupMaintenanceState(cfg *config.Config) (*startupMaintenanceState, error) {
	path, err := startupMaintenanceStatePath(cfg)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("maintenance state is not a regular file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var persisted persistedStartupMaintenance
	if err := json.Unmarshal(contents, &persisted); err != nil {
		return nil, fmt.Errorf("decode maintenance state: %w", err)
	}
	if persisted.Since.IsZero() || strings.TrimSpace(persisted.Reason) == "" {
		return nil, errors.New("maintenance state is missing its reason or start time")
	}
	return &startupMaintenanceState{
		reason: persisted.Reason, since: persisted.Since.UTC(), entered: persisted.Entered,
		exited: persisted.Exited,
	}, nil
}

func persistStartupMaintenanceState(cfg *config.Config, state *startupMaintenanceState) error {
	path, err := startupMaintenanceStatePath(cfg)
	if err != nil {
		return err
	}
	state.mu.RLock()
	persisted := persistedStartupMaintenance{
		Reason: state.reason, Since: state.since.UTC(), Entered: state.entered, Exited: state.exited,
	}
	state.mu.RUnlock()
	contents, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".maintenance-state-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
