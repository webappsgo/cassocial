package server

import (
	"context"
	"fmt"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

type clusterConfigWriter struct {
	db  *store.DB
	cfg *config.Config
}

// BindClusterConfigWriter routes later config-file save calls for shared keys
// through revision-checked database writes.
func BindClusterConfigWriter(cfg *config.Config, db *store.DB) {
	if cfg == nil || db == nil || !isClusterConfigDatabase(db.Driver) {
		return
	}
	cfg.SetSharedSettingWriter(&clusterConfigWriter{db: db, cfg: cfg})
}

func isClusterConfigDatabase(driver string) bool {
	switch driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
		return true
	default:
		return false
	}
}

func (writer *clusterConfigWriter) WriteSharedSetting(key string, value any) error {
	encoded, err := config.EncodeClusterSetting(value)
	if err != nil {
		return fmt.Errorf("encode shared configuration key %q: %w", key, err)
	}
	entries, err := writer.db.ListClusterConfigEntries()
	if err != nil {
		return fmt.Errorf("read shared configuration revision for %q: %w", key, err)
	}
	var expectedRevision *int64
	for _, entry := range entries {
		if entry.Key != key {
			continue
		}
		if entry.Value == encoded {
			return nil
		}
		revision := entry.Revision
		expectedRevision = &revision
		break
	}
	_, err = writer.db.WriteClusterConfigEntry(context.Background(), key, encoded, expectedRevision, "node:"+writer.cfg.Cluster.NodeID)
	if err != nil {
		return fmt.Errorf("write shared configuration key %q: %w", key, err)
	}
	return nil
}

func (writer *clusterConfigWriter) SyncSharedSettings() error {
	if err := SynchronizeClusterConfig(context.Background(), writer.db, writer.cfg); err != nil {
		return fmt.Errorf("synchronize generated cluster configuration: %w", err)
	}
	return nil
}
