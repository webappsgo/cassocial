package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

const runtimeConfigPollInterval = 5 * time.Second

type runtimeLimitConfigManager struct {
	config               *config.Config
	db                   *store.DB
	apply                func(config.LimitConfig)
	applyTor             func(config.TorConfig) error
	applyURL             func(string, config.URLDetectionConfig)
	lastPublicOrigin     string
	lastURLDetection     config.URLDetectionConfig
	lastTorConfig        config.TorConfig
	lastFileSet          string
	lastSecretsFileStamp string
	lastDBVersion        int64
	lastSecretVersion    int64
	clusterMode          bool
	pendingRestart       bool
	restartSettings      []string
	mu                   sync.Mutex
}

func newRuntimeLimitConfigManager(cfg *config.Config, db *store.DB, apply func(config.LimitConfig), applyTor ...func(config.TorConfig) error) (*runtimeLimitConfigManager, error) {
	if cfg == nil || apply == nil {
		return nil, fmt.Errorf("runtime configuration manager requires config and apply function")
	}
	stamp, err := config.ReloadFileSetStamp(cfg)
	if err != nil {
		return nil, err
	}
	secretsFileStamp, err := config.SecretsFileStamp(cfg)
	if err != nil {
		return nil, err
	}
	manager := &runtimeLimitConfigManager{config: cfg, db: db, apply: apply, lastFileSet: stamp, lastSecretsFileStamp: secretsFileStamp, lastTorConfig: cfg.Tor, lastPublicOrigin: cfg.Server.PublicOrigin, lastURLDetection: cfg.Server.URLDetection}
	if len(applyTor) > 0 {
		manager.applyTor = applyTor[0]
	}
	if db != nil && isClusterConfigDatabase(db.Driver) {
		manager.clusterMode = true
		manager.lastDBVersion = -1
		manager.lastSecretVersion = -1
	}
	return manager, nil
}

func (manager *runtimeLimitConfigManager) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	if manager == nil || ctx == nil {
		close(done)
		return done
	}
	if err := manager.Check(ctx); err != nil && ctx.Err() == nil {
		log.Printf("WARN: runtime configuration reload rejected; active settings were retained")
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(runtimeConfigPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := manager.Check(ctx); err != nil && ctx.Err() == nil {
					log.Printf("WARN: runtime configuration reload rejected; active settings were retained")
				}
			}
		}
	}()
	return done
}

func (manager *runtimeLimitConfigManager) Check(ctx context.Context) error {
	if manager == nil || ctx == nil {
		return fmt.Errorf("runtime configuration manager and context are required")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.clusterMode {
		if err := manager.applyClusterEncryptionKeyRotation(); err != nil {
			return err
		}
		secretsFileStamp, err := config.SecretsFileStamp(manager.config)
		if err != nil {
			return err
		}
		if secretsFileStamp != manager.lastSecretsFileStamp {
			if err := manager.writeHandEditedClusterSecrets(ctx); err != nil {
				return fmt.Errorf("publish changed cluster secrets: %w", err)
			}
			manager.lastSecretsFileStamp = secretsFileStamp
		}
		version, err := manager.db.ClusterConfigVersion(ctx)
		if err != nil {
			return err
		}
		if version != manager.lastDBVersion {
			if err := SynchronizeClusterConfig(ctx, manager.db, manager.config); err != nil {
				return fmt.Errorf("synchronize changed cluster configuration: %w", err)
			}
			manager.lastDBVersion = version
		}
		secretVersion, err := manager.db.ClusterSecretVersion(ctx)
		if err != nil {
			return err
		}
		if secretVersion != manager.lastSecretVersion {
			if err := SynchronizeClusterConfig(ctx, manager.db, manager.config); err != nil {
				return fmt.Errorf("synchronize changed cluster secrets: %w", err)
			}
			manager.lastSecretVersion = secretVersion
		}
	}
	stamp, err := config.ReloadFileSetStamp(manager.config)
	if err != nil {
		return err
	}
	if stamp == manager.lastFileSet {
		return nil
	}
	previousStamp := manager.lastFileSet
	manager.lastFileSet = stamp
	candidate, err := config.LoadReloadCandidate(manager.config)
	if err != nil {
		return fmt.Errorf("reject changed configuration file set: %w", err)
	}
	restartSettings := config.DeferRestartRequiredSettings(manager.config, candidate)
	if manager.applyTor != nil && manager.lastTorConfig != candidate.Tor {
		if err := manager.applyTor(candidate.Tor); err != nil {
			manager.lastFileSet = previousStamp
			return fmt.Errorf("apply changed Tor configuration: %w", err)
		}
		manager.lastTorConfig = candidate.Tor
	}
	manager.apply(candidate.Limit.Clone())
	if manager.applyURL != nil && (manager.lastPublicOrigin != candidate.Server.PublicOrigin || manager.lastURLDetection != candidate.Server.URLDetection) {
		manager.applyURL(candidate.Server.PublicOrigin, candidate.Server.URLDetection)
		manager.lastPublicOrigin = candidate.Server.PublicOrigin
		manager.lastURLDetection = candidate.Server.URLDetection
	}
	manager.pendingRestart = len(restartSettings) > 0
	manager.restartSettings = append(manager.restartSettings[:0], restartSettings...)
	if manager.clusterMode {
		manager.lastSecretsFileStamp, err = config.SecretsFileStamp(manager.config)
		if err != nil {
			return err
		}
	}
	return nil
}

func (manager *runtimeLimitConfigManager) applyClusterEncryptionKeyRotation() error {
	newKey, version, err := manager.db.ClusterEncryptionKeyRotation(manager.config.Server.Security.EncryptionKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	defer zeroRuntimeEncryptionKey(newKey)
	if version <= int64(manager.config.Server.Security.EncryptionKeyVersion) {
		_, err := manager.db.CompleteClusterEncryptionKeyRotation(version)
		return err
	}
	oldKey := append([]byte(nil), manager.config.Server.Security.EncryptionKey...)
	defer zeroRuntimeEncryptionKey(oldKey)
	if err := config.StageEncryptionKey(manager.config.ConfigDir, oldKey, newKey, int(version)); err != nil {
		return err
	}
	if err := config.ActivateStagedEncryptionKey(manager.config.ConfigDir); err != nil {
		return err
	}
	manager.config.Server.Security.EncryptionKey = append([]byte(nil), newKey...)
	manager.config.Server.Security.EncryptionKeyVersion = int(version)
	if err := manager.db.ReencryptClusterSecrets(oldKey, newKey, manager.config.Cluster.NodeID); err != nil {
		return err
	}
	_, err = manager.db.CompleteClusterEncryptionKeyRotation(version)
	return err
}

func zeroRuntimeEncryptionKey(key []byte) {
	for index := range key {
		key[index] = 0
	}
}

func (manager *runtimeLimitConfigManager) writeHandEditedClusterSecrets(ctx context.Context) error {
	local, err := config.ClusterSharedSecretValues(manager.config.ConfigDir)
	if err != nil {
		return err
	}
	remote, err := manager.db.DecryptedClusterSecrets(manager.config.Server.Security.EncryptionKey)
	if err != nil {
		return err
	}
	keys := make(map[string]struct{}, len(local)+len(remote))
	for key := range local {
		keys[key] = struct{}{}
	}
	for key := range remote {
		keys[key] = struct{}{}
	}
	orderedKeys := make([]string, 0, len(keys))
	for key := range keys {
		orderedKeys = append(orderedKeys, key)
	}
	sort.Strings(orderedKeys)
	for _, key := range orderedKeys {
		localValue, localExists := local[key]
		remoteValue, remoteExists := remote[key]
		if localExists == remoteExists && localValue == remoteValue {
			continue
		}
		updatedBy := "node:" + manager.config.Cluster.NodeID
		if localExists {
			if _, err := manager.db.WriteClusterSecret(ctx, key, localValue, manager.config.Server.Security.EncryptionKey, updatedBy); err != nil {
				return err
			}
		} else if _, err := manager.db.DeleteClusterSecret(ctx, key, manager.config.Server.Security.EncryptionKey, updatedBy); err != nil {
			return err
		}
	}
	return nil
}

func (manager *runtimeLimitConfigManager) PendingRestart() (bool, []string) {
	if manager == nil {
		return false, nil
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.pendingRestart, append([]string(nil), manager.restartSettings...)
}
