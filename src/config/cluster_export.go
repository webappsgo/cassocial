package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var standaloneAssetNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

type removeStandaloneConfigValue struct{}

const clusterSharedConfigHeader = "# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n"

// WriteClusterSharedSettings writes the local generated cache of shared keys.
func WriteClusterSharedSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	keys := make([]string, 0, len(settings))
	for key := range settings {
		if key == "cluster.node_id" || key == "cluster.display_name" || key == "cluster.public_url" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		parts := strings.Split(key, ".")
		for _, part := range parts {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("shared configuration key %q is invalid", key)
			}
		}
		if strings.HasPrefix(key, "assets.") {
			return fmt.Errorf("shared asset key %q must be written as an asset file", key)
		}
		if err := setConfigNodePath(root, parts, settings[key], false); err != nil {
			return fmt.Errorf("write shared setting %q: %w", key, err)
		}
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("marshal shared cluster settings: %w", err)
	}
	path := filepath.Join(configDir, "server.d", "cluster.yml")
	if err := replaceConfigDropIn(path, append([]byte(clusterSharedConfigHeader), data...)); err != nil {
		return fmt.Errorf("write generated shared cluster settings: %w", err)
	}
	return nil
}

// ClusterSharedSecretValues reads the cluster-shared values from secrets.yml.
func ClusterSharedSecretValues(configDir string) (map[string]string, error) {
	path := filepath.Join(configDir, "secrets.yml")
	resolved, err := resolvePathForWrite(path)
	if err != nil {
		return nil, fmt.Errorf("resolve cluster secrets: %w", err)
	}
	if err := validateClusterSecretsFile(resolved); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(resolved)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read cluster secrets: %w", err)
	}
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse cluster secrets: %w", err)
	}
	values := make(map[string]string)
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("cluster secrets must contain a mapping")
	}
	if err := flattenClusterSecretNode(document.Content[0], nil, values); err != nil {
		return nil, err
	}
	return values, nil
}

func flattenClusterSecretNode(node *yaml.Node, parent []string, values map[string]string) error {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		path := append(append([]string(nil), parent...), key)
		if value.Kind == yaml.MappingNode {
			if err := flattenClusterSecretNode(value, path, values); err != nil {
				return err
			}
			continue
		}
		name := strings.Join(path, ".")
		if !clusterSharedSecretName(name) {
			continue
		}
		var decoded any
		if err := value.Decode(&decoded); err != nil {
			return fmt.Errorf("decode cluster secret %q: %w", name, err)
		}
		values[name] = fmt.Sprint(decoded)
	}
	return nil
}

// WriteClusterSharedSecrets atomically replaces shared values while retaining
// node-local credentials and comments in the node's secrets.yml.
func WriteClusterSharedSecrets(configDir string, values map[string]string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "secrets.yml")
	resolved, err := resolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve cluster secrets: %w", err)
	}
	if err := validateClusterSecretsFile(resolved); err != nil {
		return err
	}
	document := yaml.Node{Kind: yaml.DocumentNode}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if data, err := os.ReadFile(resolved); err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse existing cluster secrets: %w", err)
		}
		if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return errors.New("existing cluster secrets must contain a mapping")
		}
		root = document.Content[0]
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read existing cluster secrets: %w", err)
	} else {
		document.Content = []*yaml.Node{root}
	}
	current := make(map[string]string)
	if err := flattenAllSecretNames(root, nil, current); err != nil {
		return err
	}
	for name := range current {
		if !clusterSharedSecretName(name) {
			continue
		}
		if _, exists := values[name]; !exists {
			if err := setConfigNodePath(root, strings.Split(name, "."), nil, true); err != nil {
				return fmt.Errorf("remove stale cluster secret %q: %w", name, err)
			}
		}
	}
	keys := make([]string, 0, len(values))
	for name := range values {
		if !clusterSharedSecretName(name) || !validClusterSecretName(name) {
			return fmt.Errorf("cluster secret key %q is node-local or reserved", name)
		}
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		var value any = values[name]
		if name == "server.security.encryption_key_version" {
			version, err := strconv.Atoi(values[name])
			if err != nil || version < 1 {
				return errors.New("cluster encryption key version is invalid")
			}
			value = version
		}
		if err := setConfigNodePath(root, strings.Split(name, "."), value, false); err != nil {
			return fmt.Errorf("write cluster secret %q: %w", name, err)
		}
	}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("marshal cluster secrets: %w", err)
	}
	return writeAtomicSecretsFile(configDir, resolved, data)
}

func flattenAllSecretNames(node *yaml.Node, parent []string, values map[string]string) error {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		path := append(append([]string(nil), parent...), node.Content[index].Value)
		value := node.Content[index+1]
		if value.Kind == yaml.MappingNode {
			if err := flattenAllSecretNames(value, path, values); err != nil {
				return err
			}
			continue
		}
		values[strings.Join(path, ".")] = ""
	}
	return nil
}

func clusterSharedSecretName(name string) bool {
	return !clusterNodeLocalSecret(name) && name != "server.security.encryption_key" && strings.TrimSpace(name) != ""
}

func validClusterSecretName(name string) bool {
	if name != strings.TrimSpace(name) || name != strings.ToLower(name) || len(name) > 255 {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if strings.TrimSpace(part) == "" {
			return false
		}
	}
	return true
}

func validateClusterSecretsFile(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect cluster secrets file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("cluster secrets file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("protect cluster secrets file: %w", err)
		}
		return errors.New("cluster secrets file permissions were corrected; retry the read")
	}
	return nil
}

func clusterNodeLocalSecret(name string) bool {
	if standaloneRemoteDatabaseSecret(name) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "server.cache.password", "server.cache.url", "cache.password", "cache.url":
		return true
	default:
		return false
	}
}

// AppendClusterSecretAudit records a secret name and node without its value.
func AppendClusterSecretAudit(logDir, key, nodeID string) error {
	return AppendClusterSecretAuditEvent(logDir, key, nodeID, 0, time.Now().UTC())
}

// AppendClusterSecretAuditEvent appends a durable cluster secret audit event.
func AppendClusterSecretAuditEvent(logDir, key, nodeID string, version int64, at time.Time) error {
	if strings.TrimSpace(logDir) == "" || strings.TrimSpace(key) == "" || strings.TrimSpace(nodeID) == "" {
		return errors.New("cluster secret audit requires a log directory, key and node")
	}
	if version < 0 || (version > 0 && at.IsZero()) {
		return errors.New("cluster secret audit version and timestamp are invalid")
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return fmt.Errorf("create cluster secret audit directory: %w", err)
	}
	entry := map[string]any{
		"timestamp": at.UTC().Format(time.RFC3339),
		"event":     "config.secret_changed",
		"key":       key,
		"node":      nodeID,
	}
	if version > 0 {
		entry["version"] = version
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode cluster secret audit event: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(logDir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open cluster secret audit log: %w", err)
	}
	writeErr := file.Chmod(0600)
	if writeErr == nil {
		_, writeErr = file.Write(append(data, '\n'))
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("write cluster secret audit event: %w", errors.Join(writeErr, closeErr))
	}
	return nil
}

func writeAtomicSecretsFile(configDir, path string, data []byte) error {
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create secrets parent directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".secrets-*.yml")
	if err != nil {
		return fmt.Errorf("create temporary cluster secrets: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := enforcePrivatePath(temporaryPath, false); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary cluster secrets: %w", err)
	}
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary cluster secrets: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary cluster secrets: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary cluster secrets: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace cluster secrets: %w", err)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open cluster secrets directory for sync: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync cluster secrets directory: %w", err)
	}
	return nil
}

// WriteSharedSettingsToServerFile writes the shared dotted keys into server.yml.
func WriteSharedSettingsToServerFile(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "server.yml")
	resolved, err := resolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve standalone server.yml: %w", err)
	}
	data, err := os.ReadFile(resolved)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read standalone server.yml: %w", err)
	}
	document := yaml.Node{Kind: yaml.DocumentNode}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if len(data) != 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse standalone server.yml: %w", err)
		}
		if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return errors.New("standalone server.yml must contain a mapping")
		}
		root = document.Content[0]
	} else {
		document.Content = []*yaml.Node{root}
	}
	keys := make([]string, 0, len(settings))
	for key := range settings {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		parts := strings.Split(key, ".")
		for _, part := range parts {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("shared configuration key %q is invalid", key)
			}
		}
		if strings.HasPrefix(key, "assets.") {
			return fmt.Errorf("shared asset key %q must be written as an asset file", key)
		}
		if _, remove := settings[key].(removeStandaloneConfigValue); remove {
			if err := setConfigNodePath(root, parts, nil, true); err != nil {
				return fmt.Errorf("remove node-local setting %q from server.yml: %w", key, err)
			}
			continue
		}
		if err := setConfigNodePath(root, parts, settings[key], false); err != nil {
			return fmt.Errorf("write shared setting %q to server.yml: %w", key, err)
		}
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("marshal standalone server.yml: %w", err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create standalone config directory: %w", err)
	}
	if err := replaceConfigDropIn(resolved, updated); err != nil {
		return fmt.Errorf("write standalone server.yml: %w", err)
	}
	if err := os.Chmod(resolved, 0600); err != nil {
		return fmt.Errorf("protect standalone server.yml: %w", err)
	}
	return nil
}

// WriteStandaloneSQLiteConfig merges shared settings and points this node at
// its local server.db while removing remote database connection fields.
func WriteStandaloneSQLiteConfig(configDir, dataDir string, shared map[string]any) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data directory is required")
	}
	settings := make(map[string]any, len(shared)+7)
	for key, value := range shared {
		if strings.HasPrefix(key, "cluster.") || key == "cluster" {
			continue
		}
		settings[key] = value
	}
	settings["cluster"] = removeStandaloneConfigValue{}
	settings["server.database.driver"] = "sqlite"
	settings["server.database.name"] = filepath.Join(dataDir, "db", "server.db")
	for _, field := range []string{"url", "host", "port", "user", "password", "ssl_mode"} {
		settings["server.database."+field] = removeStandaloneConfigValue{}
	}
	return WriteSharedSettingsToServerFile(configDir, settings)
}

func CompletePrunedClusterConfigCleanup(configDir string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	resolvedSecrets, err := resolvePathForWrite(secretsPath)
	if err != nil {
		return fmt.Errorf("resolve pruned-node secrets: %w", err)
	}
	if info, err := os.Lstat(resolvedSecrets); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("pruned-node secrets file must be regular")
		}
		data, err := os.ReadFile(resolvedSecrets)
		if err != nil {
			return fmt.Errorf("read pruned-node secrets: %w", err)
		}
		values := make(map[string]interface{})
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse pruned-node secrets: %w", err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse pruned-node secrets mapping: %w", err)
		}
		if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return errors.New("pruned-node secrets must contain a mapping")
		}
		leafNames := make(map[string]string)
		if err := flattenAllSecretNames(document.Content[0], nil, leafNames); err != nil {
			return fmt.Errorf("inspect pruned-node shared secrets: %w", err)
		}
		for name := range leafNames {
			if clusterSharedSecretName(name) || name == "server.security.encryption_key" || clusterNodeLocalSecret(name) {
				deleteSecretPath(values, strings.Split(name, "."))
			}
		}
		if err := writeSecretsValues(configDir, resolvedSecrets, values); err != nil {
			return fmt.Errorf("remove pruned-node cluster secrets: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect pruned-node secrets: %w", err)
	}
	if err := WriteSharedSettingsToServerFile(configDir, map[string]any{"cluster": removeStandaloneConfigValue{}}); err != nil {
		return fmt.Errorf("remove pruned-node cluster configuration: %w", err)
	}
	clusterDropIn := filepath.Join(configDir, "server.d", "cluster.yml")
	if info, err := os.Lstat(clusterDropIn); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("generated cluster configuration must be a regular file")
		}
		data, err := os.ReadFile(clusterDropIn)
		if err != nil {
			return fmt.Errorf("read generated cluster configuration: %w", err)
		}
		if !bytes.HasPrefix(data, []byte(clusterSharedConfigHeader)) {
			return errors.New("refusing to remove a cluster configuration without its generated header")
		}
		if err := os.Remove(clusterDropIn); err != nil {
			return fmt.Errorf("remove generated cluster configuration: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect generated cluster configuration: %w", err)
	}
	return nil
}

// WriteStandaloneSecrets replaces secrets.yml and installs a new standalone
// encryption key at version 1. Secret values are supplied in plaintext and
// remain protected by the file's 0600 permissions.
func WriteStandaloneSecrets(configDir string, values map[string]string, encryptionKey []byte) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	if len(encryptionKey) != 32 {
		return errors.New("standalone encryption key must be 32 bytes")
	}
	root := make(map[string]interface{})
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if standaloneRemoteDatabaseSecret(key) {
			continue
		}
		parts := strings.Split(key, ".")
		if key == "" {
			return errors.New("standalone secret key cannot be empty")
		}
		current := root
		for _, part := range parts[:len(parts)-1] {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("standalone secret key %q is invalid", key)
			}
			stored, exists := current[part]
			child, isMapping := stored.(map[string]interface{})
			if exists && !isMapping {
				return fmt.Errorf("standalone secret key %q conflicts with an existing value", key)
			}
			if !exists {
				child = make(map[string]interface{})
				current[part] = child
			}
			current = child
		}
		leaf := parts[len(parts)-1]
		if strings.TrimSpace(leaf) == "" {
			return fmt.Errorf("standalone secret key %q is invalid", key)
		}
		if _, exists := current[leaf].(map[string]interface{}); exists {
			return fmt.Errorf("standalone secret key %q conflicts with a parent key", key)
		}
		current[leaf] = values[key]
	}
	security := ensureNestedMap(ensureNestedMap(root, "server"), "security")
	security["encryption_key"] = base64.StdEncoding.EncodeToString(encryptionKey)
	security["encryption_key_version"] = 1
	return writeSecretsValues(configDir, filepath.Join(configDir, "secrets.yml"), root)
}

func standaloneRemoteDatabaseSecret(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "server.database.password", "server.database.token", "server.database.url",
		"database.password", "database.token", "database.url",
		"db.password", "db.token", "db.url":
		return true
	default:
		return false
	}
}

// WriteClusterAssetFiles atomically replaces each validated asset in the
// private data_dir/assets directory.
func WriteClusterAssetFiles(dataDir string, assets map[string][]byte) error {
	return ApplyClusterAssetSnapshot(dataDir, assets, nil)
}

// ApplyClusterAssetSnapshot writes current shared assets and removes exact tombstoned names.
func ApplyClusterAssetSnapshot(dataDir string, assets map[string][]byte, deleted []string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data directory is required")
	}
	assetsDir := filepath.Join(dataDir, "assets")
	info, err := os.Lstat(assetsDir)
	if err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("asset destination must be a real directory")
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect asset destination: %w", err)
	}
	if err := os.MkdirAll(assetsDir, 0700); err != nil {
		return fmt.Errorf("create asset destination: %w", err)
	}
	if err := os.Chmod(assetsDir, 0700); err != nil {
		return fmt.Errorf("protect asset destination: %w", err)
	}
	names := make([]string, 0, len(assets))
	for name := range assets {
		if !standaloneAssetNamePattern.MatchString(name) || name == "." || name == ".." {
			return fmt.Errorf("asset name %q is invalid", name)
		}
		if len(assets[name]) > 256*1024 {
			return fmt.Errorf("asset %q exceeds 256 KiB", name)
		}
		names = append(names, name)
	}
	deletedNames := make(map[string]struct{}, len(deleted))
	for _, name := range deleted {
		if !standaloneAssetNamePattern.MatchString(name) || name == "." || name == ".." {
			return fmt.Errorf("asset tombstone name %q is invalid", name)
		}
		if _, exists := deletedNames[name]; exists {
			return fmt.Errorf("asset tombstone %q is duplicated", name)
		}
		if _, stillPresent := assets[name]; stillPresent {
			return fmt.Errorf("asset %q is both present and deleted", name)
		}
		deletedNames[name] = struct{}{}
	}
	sort.Strings(names)
	for _, name := range names {
		if err := replaceConfigDropIn(filepath.Join(assetsDir, name), assets[name]); err != nil {
			return fmt.Errorf("write asset %q: %w", name, err)
		}
	}
	sort.Strings(deleted)
	for _, name := range deleted {
		path := filepath.Join(assetsDir, name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove tombstoned asset %q: %w", name, err)
		}
	}
	return nil
}
