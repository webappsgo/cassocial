package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ReloadFileSetStamp fingerprints the files that can alter a live reload
// candidate without reading or rewriting their contents.
func ReloadFileSetStamp(cfg *Config) (string, error) {
	if cfg == nil || cfg.ConfigDir == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	paths := []string{
		filepath.Join(cfg.ConfigDir, "server.yml"),
		filepath.Join(cfg.ConfigDir, "secrets.yml"),
	}
	dropInDir := effectiveConfigDropInDirectory(cfg.ConfigDir)
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("read config drop-in directory: %w", err)
	}
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && isConfigDropInName(entry.Name()) {
				paths = append(paths, filepath.Join(dropInDir, entry.Name()))
			}
		}
	}
	if cfg.DataDir != "" {
		assetsDir := filepath.Join(cfg.DataDir, "assets")
		assetEntries, err := os.ReadDir(assetsDir)
		if err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("read asset directory: %w", err)
		}
		if err == nil {
			for _, entry := range assetEntries {
				if !entry.IsDir() {
					paths = append(paths, filepath.Join(assetsDir, entry.Name()))
				}
			}
		}
	}
	sort.Strings(paths)
	hash := sha256.New()
	for _, path := range paths {
		info, statErr := os.Lstat(path)
		if os.IsNotExist(statErr) {
			_, _ = fmt.Fprintf(hash, "%s\x00missing\x00", path)
			continue
		}
		if statErr != nil {
			return "", fmt.Errorf("stat reload file %q: %w", path, statErr)
		}
		_, _ = fmt.Fprintf(hash, "%s\x00%s\x00%s\x00%d\x00%d\x00", path, info.Mode().String(), strconv.FormatInt(info.Size(), 10), info.ModTime().UnixNano(), info.Mode().Perm())
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

// SecretsFileStamp fingerprints only secrets.yml so cluster edits can be
// published before a newer database snapshot replaces the local file.
func SecretsFileStamp(cfg *Config) (string, error) {
	if cfg == nil || cfg.ConfigDir == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	path := filepath.Join(cfg.ConfigDir, "secrets.yml")
	resolved, err := resolvePathForWrite(path)
	if err != nil {
		return "", fmt.Errorf("resolve secrets file: %w", err)
	}
	info, err := os.Stat(resolved)
	if os.IsNotExist(err) {
		return fmt.Sprintf("%s:missing", resolved), nil
	}
	if err != nil {
		return "", fmt.Errorf("stat secrets file: %w", err)
	}
	return fmt.Sprintf("%s:%s:%d:%d:%d", resolved, info.Mode().String(), info.Size(), info.ModTime().UnixNano(), info.Mode().Perm()), nil
}

var configReferencePattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)

// LoadReloadCandidate reads and validates a detached configuration snapshot.
// It never migrates, generates, or persists configuration or secret values.
func LoadReloadCandidate(active *Config, overrides ...Overrides) (*Config, error) {
	if active == nil {
		return nil, fmt.Errorf("active config is required")
	}
	if active.ConfigDir == "" {
		return nil, fmt.Errorf("active config directory is empty")
	}
	candidate := &Config{
		ConfigDir: active.ConfigDir,
		DataDir:   active.DataDir,
		CacheDir:  active.CacheDir,
		LogDir:    active.LogDir,
		BackupDir: active.BackupDir,
	}
	if err := candidate.setDefaults(); err != nil {
		return nil, fmt.Errorf("initialize reload defaults: %w", err)
	}
	basePath := filepath.Join(active.ConfigDir, "server.yml")
	data, err := readReloadConfigFile(basePath)
	if err != nil {
		return nil, fmt.Errorf("read reload base config: %w", err)
	}
	data, _, err = moveLegacyDatabaseSettings(data)
	if err != nil {
		return nil, fmt.Errorf("normalize reload base config: %w", err)
	}
	data, _, err = moveLegacySchedulerSetting(data)
	if err != nil {
		return nil, fmt.Errorf("normalize reload base config: %w", err)
	}
	data, _, err = moveLegacyCanonicalPaths(data)
	if err != nil {
		return nil, fmt.Errorf("normalize reload base config: %w", err)
	}
	data, err = sanitizePrivacyLayer(data, candidate.Server.Privacy, "server.yml")
	if err != nil {
		return nil, fmt.Errorf("normalize reload privacy config: %w", err)
	}
	root, err := parseReloadYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", basePath, err)
	}
	root = expandConfigReferences(root)
	privacyCandidate, err := cloneConfig(candidate)
	if err != nil {
		return nil, fmt.Errorf("snapshot privacy defaults: %w", err)
	}
	privacyLower, err := cloneConfig(privacyCandidate)
	if err != nil {
		return nil, fmt.Errorf("snapshot lower privacy defaults: %w", err)
	}
	baseLayer, err := yaml.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("marshal base privacy configuration: %w", err)
	}
	if err := yaml.Unmarshal(baseLayer, privacyCandidate); err != nil {
		return nil, fmt.Errorf("decode base privacy configuration: %w", err)
	}
	if err := fallbackInvalidPrivacySettings(privacyCandidate, privacyLower, "server.yml"); err != nil {
		return nil, err
	}

	dropInDir := effectiveConfigDropInDirectory(active.ConfigDir)
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config drop-in directory: %w", err)
	}
	if err == nil {
		files := make([]string, 0, len(entries))
		for _, entry := range entries {
			if entry.IsDir() || !isConfigDropInName(entry.Name()) {
				continue
			}
			files = append(files, entry.Name())
		}
		sort.Slice(files, func(i, j int) bool {
			if files[i] == "cluster.yml" {
				return false
			}
			if files[j] == "cluster.yml" {
				return true
			}
			return files[i] < files[j]
		})
		for _, name := range files {
			path := filepath.Join(dropInDir, name)
			dropData, readErr := readReloadConfigFile(path)
			if readErr != nil {
				return nil, fmt.Errorf("read config drop-in %s: %w", name, readErr)
			}
			dropData, _, err = moveLegacyDatabaseSettings(dropData)
			if err != nil {
				return nil, fmt.Errorf("normalize config drop-in %s: %w", name, err)
			}
			dropData, _, err = moveLegacySchedulerSetting(dropData)
			if err != nil {
				return nil, fmt.Errorf("normalize config drop-in %s: %w", name, err)
			}
			dropData, _, err = moveLegacyCanonicalPaths(dropData)
			if err != nil {
				return nil, fmt.Errorf("normalize config drop-in %s: %w", name, err)
			}
			dropData, err = sanitizePrivacyLayer(dropData, privacyCandidate.Server.Privacy, name)
			if err != nil {
				return nil, fmt.Errorf("normalize privacy in config drop-in %s: %w", name, err)
			}
			dropNode, parseErr := parseReloadYAML(dropData)
			if parseErr != nil {
				return nil, fmt.Errorf("parse config drop-in %s: %w", name, parseErr)
			}
			dropNode = expandConfigReferences(dropNode)
			dropLayer, marshalErr := yaml.Marshal(dropNode)
			if marshalErr != nil {
				return nil, fmt.Errorf("marshal config drop-in %s: %w", name, marshalErr)
			}
			privacyLower, err = cloneConfig(privacyCandidate)
			if err != nil {
				return nil, fmt.Errorf("snapshot privacy before drop-in %s: %w", name, err)
			}
			nextPrivacy, cloneErr := cloneConfig(privacyCandidate)
			if cloneErr != nil {
				return nil, fmt.Errorf("snapshot privacy drop-in %s: %w", name, cloneErr)
			}
			if err := yaml.Unmarshal(dropLayer, nextPrivacy); err != nil {
				return nil, fmt.Errorf("decode privacy drop-in %s: %w", name, err)
			}
			if err := fallbackInvalidPrivacySettings(nextPrivacy, privacyLower, name); err != nil {
				return nil, err
			}
			privacyCandidate = nextPrivacy
			mergeReloadYAML(root, dropNode, nil)
		}
	}
	merged, err := yaml.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("marshal merged reload config: %w", err)
	}
	merged, err = decodeCanonicalConfigPaths(merged)
	if err != nil {
		return nil, fmt.Errorf("decode merged canonical config paths: %w", err)
	}
	if err := yaml.Unmarshal(merged, candidate); err != nil {
		return nil, fmt.Errorf("decode merged reload config: %w", err)
	}
	candidate.Server.Privacy = privacyCandidate.Server.Privacy
	if err := applyReloadSecrets(candidate); err != nil {
		return nil, err
	}
	promoteLegacySMTPConfig(candidate)
	syncLegacySMTPConfig(candidate)
	candidate.loadFromEnv()
	if len(overrides) > 0 {
		candidate.ApplyOverrides(overrides[0])
	}
	if candidate.Server.OperatorToken == "" && candidate.Server.Token != "" {
		candidate.Server.OperatorToken = candidate.Server.Token
		candidate.Server.Token = ""
	}
	if err := candidate.Validate(); err != nil {
		return nil, fmt.Errorf("validate reload config: %w", err)
	}
	candidate.Server.OperatorTokenInvalid = !validOperatorToken(candidate.Server.OperatorToken)
	candidate.configSnapshot, err = candidate.MarshalCommented()
	if err != nil {
		return nil, fmt.Errorf("snapshot reload config: %w", err)
	}
	return candidate, nil
}

func mergeReloadYAML(target, source *yaml.Node, path []string) {
	if target.Kind != yaml.MappingNode || source.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(source.Content); index += 2 {
		key, value := source.Content[index], source.Content[index+1]
		keyPath := append(append([]string(nil), path...), key.Value)
		matched := false
		for targetIndex := 0; targetIndex+1 < len(target.Content); targetIndex += 2 {
			if target.Content[targetIndex].Value != key.Value {
				continue
			}
			current := target.Content[targetIndex+1]
			if isNamedProviderList(keyPath) && current.Kind == yaml.SequenceNode && value.Kind == yaml.SequenceNode {
				mergeNamedProviderNodes(current, value)
			} else if current.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
				mergeReloadYAML(current, value, keyPath)
			} else {
				target.Content[targetIndex+1] = value
			}
			matched = true
			break
		}
		if !matched {
			target.Content = append(target.Content, key, value)
		}
	}
}

func isNamedProviderList(path []string) bool {
	return len(path) == 4 && path[0] == "server" && path[1] == "auth" && path[3] == "providers" &&
		(path[2] == "oidc" || path[2] == "ldap" || path[2] == "saml")
}

func mergeNamedProviderNodes(target, source *yaml.Node) {
	for _, incoming := range source.Content {
		name := mappingNodeScalar(incoming, "name")
		if name == "" {
			target.Content = append(target.Content, incoming)
			continue
		}
		matched := false
		for _, existing := range target.Content {
			if mappingNodeScalar(existing, "name") == name {
				mergeReloadYAML(existing, incoming, nil)
				matched = true
				break
			}
		}
		if !matched {
			target.Content = append(target.Content, incoming)
		}
	}
}

func mappingNodeScalar(node *yaml.Node, key string) string {
	if node.Kind != yaml.MappingNode {
		return ""
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key && node.Content[index+1].Kind == yaml.ScalarNode {
			return node.Content[index+1].Value
		}
	}
	return ""
}

func readReloadConfigFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is group or world writable", path)
	}
	return os.ReadFile(path)
}

func parseReloadYAML(data []byte) (*yaml.Node, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration document must be a mapping")
	}
	return document.Content[0], nil
}

func expandConfigReferences(node *yaml.Node) *yaml.Node {
	copy := *node
	copy.Content = make([]*yaml.Node, len(node.Content))
	for i, child := range node.Content {
		copy.Content[i] = expandConfigReferences(child)
	}
	if copy.Kind == yaml.ScalarNode && copy.Tag == "!!str" {
		copy.Value = expandConfigString(copy.Value)
	}
	return &copy
}

func expandConfigString(value string) string {
	return configReferencePattern.ReplaceAllStringFunc(value, func(reference string) string {
		parts := configReferencePattern.FindStringSubmatch(reference)
		if replacement, exists := os.LookupEnv(parts[1]); exists && replacement != "" {
			return replacement
		}
		if parts[2] != "" {
			return parts[3]
		}
		return ""
	})
}

func expandReloadSecretReferences(value interface{}) interface{} {
	switch typed := value.(type) {
	case string:
		return expandConfigString(typed)
	case map[string]interface{}:
		for key, nested := range typed {
			typed[key] = expandReloadSecretReferences(nested)
		}
	case []interface{}:
		for index := range typed {
			typed[index] = expandReloadSecretReferences(typed[index])
		}
	}
	return value
}

func applyReloadSecrets(cfg *Config) error {
	values, exists, err := readSecretsValues(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("read reload secrets: %w", err)
	}
	if !exists {
		values = make(map[string]interface{})
	}
	values = expandReloadSecretReferences(values).(map[string]interface{})
	server := nestedMap(values, "server")
	if token, ok := server["token"].(string); ok && strings.TrimSpace(token) != "" {
		cfg.Server.OperatorToken = strings.TrimSpace(token)
	}
	security := nestedMap(server, "security")
	if encoded, ok := security["encryption_key"].(string); ok && encoded != "" {
		key, decodeErr := base64.StdEncoding.DecodeString(encoded)
		if decodeErr != nil || len(key) != 32 {
			return fmt.Errorf("server.security.encryption_key must be base64-encoded 32-byte data")
		}
		cfg.Server.Security.EncryptionKey = key
	}
	if version, ok := security["encryption_key_version"].(int); ok && version > 0 {
		cfg.Server.Security.EncryptionKeyVersion = version
	}
	database := nestedMap(server, "database")
	cfg.Database.SecretURL, _ = database["url"].(string)
	cfg.Database.Token, _ = database["token"].(string)
	if strings.EqualFold(cfg.Database.Driver, "libsql") || strings.EqualFold(cfg.Database.Driver, "turso") {
		candidateURL := cfg.Database.URL
		if candidateURL == "" {
			candidateURL = cfg.Database.SecretURL
		}
		cleanURL, token, _, _, normalizeErr := normalizeLibSQLURL(candidateURL)
		if normalizeErr != nil {
			return fmt.Errorf("normalize libSQL database URL: %w", normalizeErr)
		}
		if cfg.Database.Token == "" {
			cfg.Database.Token = token
		}
		if cfg.Database.URL != "" {
			cfg.Database.URL = cleanURL
		} else {
			cfg.Database.SecretURL = cleanURL
		}
	}
	if value, ok := database["password"].(string); ok {
		cfg.Database.Password = value
		cfg.Server.Database.Password = value
	}
	cfg.Server.Database.SecretURL = cfg.Database.SecretURL
	cache := nestedMap(server, "cache")
	if value, ok := cache["url"].(string); ok {
		cfg.Server.Cache.SecretURL = value
	}
	if value, ok := cache["password"].(string); ok {
		cfg.Server.Cache.Password = value
	}
	notify := nestedMap(values, "notify")
	email := nestedMap(notify, "email")
	if value, ok := email["smtp_password"].(string); ok && value != "" {
		cfg.Server.Notifications.Email.SMTP.Password = value
	} else {
		server := nestedMap(values, "server")
		legacyEmail := nestedMap(nestedMap(server, "notifications"), "email")
		if value, ok := nestedMap(legacyEmail, "smtp")["password"].(string); ok {
			cfg.Server.Notifications.Email.SMTP.Password = value
		} else if value, ok := nestedMap(values, "email")["password"].(string); ok {
			cfg.Server.Notifications.Email.SMTP.Password = value
		}
	}
	if value, ok := nestedMap(nestedMap(values, "data"), "cve")["api_key"].(string); ok {
		cfg.Data.CVE.APIKey = value
	}
	if _, err := loadAuthProviderSecrets(cfg, cfg.Server.Security.EncryptionKey); err != nil {
		return fmt.Errorf("load reload auth secrets: %w", err)
	}
	if len(cfg.Server.Security.EncryptionKey) == 32 {
		dns, dnsErr := LoadDNSCredentials(cfg.ConfigDir, cfg.Server.Security.EncryptionKey)
		if dnsErr != nil {
			return fmt.Errorf("load reload DNS credentials: %w", dnsErr)
		}
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = dns
		backupPassword, backupErr := LoadBackupEncryptionPassword(cfg.ConfigDir, cfg.Server.Security.EncryptionKey)
		if backupErr != nil {
			return fmt.Errorf("load reload backup secret: %w", backupErr)
		}
		if backupPassword != "" {
			cfg.Server.Backup.Encryption.Password = backupPassword
		}
	}
	for _, roleName := range contactWebhookRoles {
		role := contactRoleByName(&cfg.Server.Contact, roleName)
		roleMap := nestedMap(nestedMap(nestedMap(server, "contact"), roleName), "webhooks")
		role.Secrets = make(map[string]string)
		for transport := range role.Webhooks {
			if secret, ok := roleMap[transport+"_secret"].(string); ok && secret != "" {
				role.Secrets[transport] = secret
			}
		}
	}
	return nil
}
