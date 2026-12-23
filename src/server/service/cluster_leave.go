package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
	"gopkg.in/yaml.v3"
)

// ClusterLeaveReport describes the files and tables prepared before the shared
// cluster membership transaction is allowed to run.
type ClusterLeaveReport struct {
	Rows       map[string]int64
	Exclusions []store.ClusterExportExclusion
	Shared     map[string]any
}

type clusterLeaveRecoveryMarker struct {
	Version int            `json:"version"`
	NodeID  string         `json:"node_id"`
	Shared  map[string]any `json:"shared"`
}

var clusterLeaveNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// PrepareStandaloneClusterExport copies the shared snapshot to local SQLite
// and writes its file-backed configuration before any shared membership change.
func PrepareStandaloneClusterExport(ctx context.Context, db *store.DB, configDir, dataDir, nodeID string, clusterEncryptionKey []byte) (report ClusterLeaveReport, resultErr error) {
	if !clusterLeaveNodeIDPattern.MatchString(nodeID) {
		return report, errors.New("cluster node ID is required for standalone export")
	}
	snapshot, exclusions, err := db.BeginClusterExportSnapshot(ctx)
	if err != nil {
		return report, err
	}
	defer func() {
		if closeErr := snapshot.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, closeErr)
		}
	}()
	report.Exclusions = exclusions
	standaloneKey := make([]byte, 32)
	if _, err := rand.Read(standaloneKey); err != nil {
		return report, fmt.Errorf("generate standalone encryption key: %w", err)
	}
	serverPath := filepath.Join(dataDir, "db", "server.db")
	counts, err := snapshot.ImportToSQLite(ctx, serverPath, clusterEncryptionKey, standaloneKey)
	if err != nil {
		return report, fmt.Errorf("import standalone SQLite snapshot: %w", err)
	}
	expected := snapshot.RowCounts()
	if len(counts) != len(expected) {
		return report, fmt.Errorf("standalone export imported %d tables; snapshot contained %d", len(counts), len(expected))
	}
	for name, want := range expected {
		if got, ok := counts[name]; !ok || got != want {
			return report, fmt.Errorf("standalone export row count for %s is %d, snapshot has %d", name, counts[name], want)
		}
	}
	report.Rows = counts
	settings := make(map[string]any)
	for _, entry := range snapshot.ConfigurationEntries() {
		if entry.Key == "cluster.node_id" || entry.Key == "cluster.display_name" || entry.Key == "cluster.public_url" || strings.HasPrefix(entry.Key, "assets.") {
			continue
		}
		var value any
		if err := yaml.Unmarshal([]byte(entry.Value), &value); err != nil {
			return report, fmt.Errorf("decode shared setting %q: %w", entry.Key, err)
		}
		settings[entry.Key] = value
	}
	secrets, err := snapshot.DecryptedSecrets(clusterEncryptionKey)
	if err != nil {
		return report, err
	}
	assets, err := snapshot.AssetFiles()
	if err != nil {
		return report, err
	}
	if err := snapshot.Close(); err != nil {
		return report, err
	}
	if err := config.WriteClusterSharedSettings(configDir, settings); err != nil {
		return report, fmt.Errorf("write standalone shared settings: %w", err)
	}
	if err := config.WriteStandaloneSecrets(configDir, secrets, standaloneKey); err != nil {
		return report, fmt.Errorf("write standalone secrets: %w", err)
	}
	if err := config.WriteClusterAssetFiles(dataDir, assets); err != nil {
		return report, fmt.Errorf("write standalone assets: %w", err)
	}
	if err := WriteStandaloneClusterLeaveRecoveryMarker(configDir, nodeID, settings); err != nil {
		return report, fmt.Errorf("write cluster self-removal recovery marker: %w", err)
	}
	report.Shared = settings
	return report, nil
}

// WriteStandaloneClusterLeaveRecoveryMarker atomically records the node ID and
// non-secret shared settings needed to finish local cleanup after a crash.
func WriteStandaloneClusterLeaveRecoveryMarker(configDir, nodeID string, shared map[string]any) error {
	if strings.TrimSpace(configDir) == "" || !clusterLeaveNodeIDPattern.MatchString(nodeID) {
		return errors.New("configuration directory and cluster node ID are required")
	}
	if err := validateClusterLeaveRecoverySettings(shared); err != nil {
		return err
	}
	marker := clusterLeaveRecoveryMarker{Version: 1, NodeID: nodeID, Shared: shared}
	data, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("encode cluster self-removal recovery marker: %w", err)
	}
	path := clusterLeaveRecoveryMarkerPath(configDir)
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create cluster recovery marker directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("cluster self-removal recovery marker must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect cluster self-removal recovery marker: %w", err)
	}
	temporary, err := os.CreateTemp(configDir, ".cluster-leave-recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary cluster recovery marker: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary cluster recovery marker: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write cluster recovery marker: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync cluster recovery marker: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close cluster recovery marker: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install cluster recovery marker: %w", err)
	}
	if err := syncClusterLeaveDirectory(configDir); err != nil {
		return err
	}
	return nil
}

// CompleteStandaloneClusterLeaveFromMarker finishes local cleanup from the
// durable marker after shared membership has already been removed.
func CompleteStandaloneClusterLeaveFromMarker(configDir, dataDir, logDir string) error {
	marker, err := readClusterLeaveRecoveryMarker(configDir)
	if err != nil {
		return err
	}
	if marker == nil {
		return errors.New("cluster self-removal recovery marker is missing")
	}
	return CompleteStandaloneClusterLeave(configDir, dataDir, logDir, marker.NodeID, marker.Shared)
}

// RecoverStandaloneClusterLeave resolves a prepared leave after process restart.
// A present node row means the shared transaction never removed this node; a
// missing row means local cleanup must finish before standalone startup.
func RecoverStandaloneClusterLeave(db *store.DB, configDir, dataDir, logDir string) (bool, error) {
	marker, err := readClusterLeaveRecoveryMarker(configDir)
	if err != nil || marker == nil {
		return false, err
	}
	if strings.EqualFold(db.Driver, "sqlite") {
		if err := CompleteStandaloneClusterLeaveFromMarker(configDir, dataDir, logDir); err != nil {
			return false, err
		}
		return true, nil
	}
	if _, err := db.GetClusterNodeRecord(marker.NodeID); err == nil {
		if err := removeClusterLeaveRecoveryMarker(configDir, marker.NodeID); err != nil {
			return false, err
		}
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("check cluster membership while recovering self-removal: %w", err)
	}
	if err := CompleteStandaloneClusterLeaveFromMarker(configDir, dataDir, logDir); err != nil {
		return false, err
	}
	return true, nil
}

func validateClusterLeaveRecoverySettings(shared map[string]any) error {
	for key := range shared {
		name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
		for _, sensitive := range []string{".password", "_password", ".token", "_token", ".secret", "_secret", ".credential", "_credential", ".private_key", "_private_key", ".api_key", "_api_key", ".access_token", "_access_token", ".refresh_token", "_refresh_token"} {
			if strings.HasSuffix(name, sensitive) {
				return fmt.Errorf("shared setting %q may contain a secret and cannot be stored in the recovery marker", key)
			}
		}
		if strings.HasSuffix(name, ".encryption_key") || strings.HasSuffix(name, "_encryption_key") {
			return fmt.Errorf("shared setting %q contains an encryption key and cannot be stored in the recovery marker", key)
		}
	}
	return nil
}

func readClusterLeaveRecoveryMarker(configDir string) (*clusterLeaveRecoveryMarker, error) {
	path := clusterLeaveRecoveryMarkerPath(configDir)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect cluster self-removal recovery marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("cluster self-removal recovery marker must be a regular owner-only file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cluster self-removal recovery marker: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var marker clusterLeaveRecoveryMarker
	if err := decoder.Decode(&marker); err != nil {
		return nil, fmt.Errorf("decode cluster self-removal recovery marker: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF || marker.Version != 1 || !clusterLeaveNodeIDPattern.MatchString(marker.NodeID) || marker.Shared == nil {
		return nil, errors.New("cluster self-removal recovery marker is invalid")
	}
	if err := validateClusterLeaveRecoverySettings(marker.Shared); err != nil {
		return nil, err
	}
	return &marker, nil
}

func clusterLeaveRecoveryMarkerPath(configDir string) string {
	return filepath.Join(configDir, "cluster-leave.recovery.json")
}

func syncClusterLeaveDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open cluster recovery marker directory for sync: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync cluster recovery marker directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close cluster recovery marker directory: %w", err)
	}
	return nil
}

// CompleteStandaloneClusterLeave removes cluster-only local state after the
// shared node-removal transaction has committed.
func CompleteStandaloneClusterLeave(configDir, dataDir, logDir, nodeID string, shared map[string]any) error {
	if strings.TrimSpace(nodeID) == "" {
		return errors.New("cluster node ID is required for local cleanup")
	}
	privateKeyPath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	if err := wipeAndRemoveClusterFile(privateKeyPath); err != nil {
		return fmt.Errorf("remove shared PGP private key: %w", err)
	}
	if err := config.WriteStandaloneSQLiteConfig(configDir, dataDir, shared); err != nil {
		return fmt.Errorf("switch standalone configuration to SQLite: %w", err)
	}
	if err := appendClusterSelfRemovalAudit(logDir, nodeID); err != nil {
		return fmt.Errorf("write local cluster removal audit: %w", err)
	}
	if err := removeClusterLeaveRecoveryMarker(configDir, nodeID); err != nil {
		return err
	}
	return nil
}

func removeClusterLeaveRecoveryMarker(configDir, nodeID string) error {
	marker, err := readClusterLeaveRecoveryMarker(configDir)
	if err != nil {
		return err
	}
	if marker == nil {
		return nil
	}
	if marker.NodeID != nodeID {
		return errors.New("cluster self-removal recovery marker belongs to a different node")
	}
	if err := os.Remove(clusterLeaveRecoveryMarkerPath(configDir)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove cluster self-removal recovery marker: %w", err)
	}
	return syncClusterLeaveDirectory(configDir)
}

func CompletePrunedClusterRemoval(configDir, logDir, nodeID string) error {
	if strings.TrimSpace(nodeID) == "" {
		return errors.New("cluster node ID is required for local cleanup")
	}
	privateKeyPath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	if err := wipeAndRemoveClusterFile(privateKeyPath); err != nil {
		return fmt.Errorf("remove shared PGP private key: %w", err)
	}
	if err := config.CompletePrunedClusterConfigCleanup(configDir); err != nil {
		return err
	}
	if err := appendClusterSelfRemovalAudit(logDir, nodeID); err != nil {
		return fmt.Errorf("write local cluster removal audit: %w", err)
	}
	return nil
}

func wipeAndRemoveClusterFile(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("shared PGP private key must be a regular file")
	}
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	opened, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		_ = file.Close()
		if statErr != nil {
			return statErr
		}
		return errors.New("shared PGP private key changed during cleanup")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	zeros := make([]byte, 32*1024)
	remaining := opened.Size()
	for offset := int64(0); remaining > 0; {
		length := int64(len(zeros))
		if length > remaining {
			length = remaining
		}
		written, err := file.WriteAt(zeros[:length], offset)
		if err != nil {
			_ = file.Close()
			return err
		}
		if written != int(length) {
			_ = file.Close()
			return io.ErrShortWrite
		}
		offset += int64(written)
		remaining -= int64(written)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	closeErr := file.Close()
	if closeErr != nil {
		return closeErr
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) || !current.Mode().IsRegular() {
		return errors.New("shared PGP private key changed before removal")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return nil
}

func appendClusterSelfRemovalAudit(logDir, nodeID string) error {
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return fmt.Errorf("create audit directory: %w", err)
	}
	path := filepath.Join(logDir, "audit.log")
	entry := map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"level":     "audit",
		"message":   "cluster.removed_self_cleanup",
		"extra":     map[string]string{"node_id": nodeID},
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	writeErr := file.Chmod(0600)
	if writeErr == nil {
		_, writeErr = file.Write(append(data, '\n'))
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	return errors.Join(writeErr, closeErr)
}
