package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

// SynchronizeClusterConfig reconciles this node's generated shared settings
// and branding assets with the remote database snapshot.
func SynchronizeClusterConfig(ctx context.Context, db *store.DB, cfg *config.Config) error {
	if db == nil || cfg == nil {
		return errors.New("cluster configuration synchronization requires a database and configuration")
	}
	switch db.Driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
	default:
		return nil
	}
	snapshot, _, err := db.BeginClusterExportSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("read shared cluster configuration snapshot: %w", err)
	}
	entries := snapshot.ConfigurationEntries()
	assets, assetErr := snapshot.AssetFiles()
	deletedAssets, deletedErr := snapshot.DeletedAssetNames()
	closeErr := snapshot.Close()
	if assetErr != nil || deletedErr != nil || closeErr != nil {
		return errors.Join(
			wrapClusterSyncError("read shared cluster assets", assetErr),
			wrapClusterSyncError("read shared asset tombstones", deletedErr),
			closeErr,
		)
	}
	settings := make(map[string]any, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Key, "assets.") {
			continue
		}
		value, err := config.DecodeClusterSetting(entry.Value)
		if err != nil {
			return fmt.Errorf("decode shared configuration key %q: %w", entry.Key, err)
		}
		settings[entry.Key] = value
	}
	settings = config.FilterClusterSharedSettings(settings)
	if len(settings) == 0 {
		return errors.New("shared configuration database contains no usable settings")
	}
	if err := config.WriteClusterSharedSettings(cfg.ConfigDir, settings); err != nil {
		return fmt.Errorf("write generated shared cluster configuration: %w", err)
	}
	if err := config.ApplyClusterAssetSnapshot(cfg.DataDir, assets, deletedAssets); err != nil {
		return fmt.Errorf("write shared cluster assets: %w", err)
	}
	secrets, err := db.DecryptedClusterSecrets(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("read shared cluster secrets: %w", err)
	}
	if err := flushClusterSecretAudit(ctx, db, cfg); err != nil {
		return fmt.Errorf("flush shared cluster secret audit: %w", err)
	}
	if err := config.WriteClusterSharedSecrets(cfg.ConfigDir, secrets); err != nil {
		return fmt.Errorf("write shared cluster secrets: %w", err)
	}
	return nil
}

func flushClusterSecretAudit(ctx context.Context, db *store.DB, cfg *config.Config) error {
	events, err := db.PendingClusterSecretAudits(ctx)
	if err != nil {
		return err
	}
	for _, event := range events {
		if err := config.AppendClusterSecretAuditEvent(cfg.LogDir, event.Key, event.NodeID, event.Version, event.CreatedAt); err != nil {
			return err
		}
		if err := db.MarkClusterSecretAuditDelivered(ctx, event.Key, event.Version); err != nil {
			return err
		}
	}
	return nil
}

func wrapClusterSyncError(action string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", action, err)
}
