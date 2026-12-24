package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

const (
	configDropInDirectory       = "server.d"
	legacyConfigDropInDirectory = "yaml.d"
)

var renameConfigDropInFn = os.Rename
var chmodConfigPathFn = os.Chmod
var migrateConfigFileInPlaceFn = migrateConfigFileInPlace

var legacyCanonicalPathWarning sync.Once

type configPathMigration struct {
	legacy    []string
	canonical []string
}

var canonicalPathMigrations = []configPathMigration{
	{legacy: []string{"server", "tor", "enabled"}, canonical: []string{"tor", "enabled"}},
	{legacy: []string{"server", "tor", "binary"}, canonical: []string{"tor", "binary"}},
	{legacy: []string{"server", "tor", "expose"}, canonical: []string{"tor", "expose"}},
	{legacy: []string{"server", "tor", "contact_email"}, canonical: []string{"tor", "contact_email"}},
	{legacy: []string{"server", "tor", "use_network"}, canonical: []string{"tor", "use_network"}},
	{legacy: []string{"server", "tor", "allow_user_preference"}, canonical: []string{"tor", "allow_user_preference"}},
	{legacy: []string{"server", "auth", "password_reset_ttl"}, canonical: []string{"user", "password_reset_ttl"}},
	{legacy: []string{"auth", "password_reset_ttl"}, canonical: []string{"user", "password_reset_ttl"}},
	{legacy: []string{"server", "auth", "partial_session_ttl"}, canonical: []string{"user", "auth", "partial_session_ttl"}},
	{legacy: []string{"auth", "partial_session_ttl"}, canonical: []string{"user", "auth", "partial_session_ttl"}},
	{legacy: []string{"server", "auth", "require_2fa"}, canonical: []string{"user", "auth", "require_2fa"}},
	{legacy: []string{"server", "auth", "allow_2fa"}, canonical: []string{"user", "auth", "allow_2fa"}},
	{legacy: []string{"server", "security", "reports", "retention_days"}, canonical: []string{"security", "reports", "retention_days"}},
	{legacy: []string{"server", "notifications", "email", "smtp", "host"}, canonical: []string{"notify", "email", "smtp_host"}},
	{legacy: []string{"server", "notifications", "email", "smtp", "port"}, canonical: []string{"notify", "email", "smtp_port"}},
	{legacy: []string{"server", "notifications", "email", "smtp", "username"}, canonical: []string{"notify", "email", "smtp_username"}},
	{legacy: []string{"server", "notifications", "email", "smtp", "password"}, canonical: []string{"notify", "email", "smtp_password"}},
	{legacy: []string{"server", "notifications", "email", "smtp", "tls"}, canonical: []string{"notify", "email", "smtp_tls"}},
	{legacy: []string{"server", "notifications", "email", "from", "name"}, canonical: []string{"notify", "email", "from_name"}},
	{legacy: []string{"server", "notifications", "email", "from", "email"}, canonical: []string{"notify", "email", "from_email"}},
	{legacy: []string{"server", "notifications", "email", "from_name"}, canonical: []string{"notify", "email", "from_name"}},
	{legacy: []string{"server", "notifications", "email", "from_email"}, canonical: []string{"notify", "email", "from_email"}},
	{legacy: []string{"server", "email", "smtp", "host"}, canonical: []string{"notify", "email", "smtp_host"}},
	{legacy: []string{"server", "email", "smtp", "port"}, canonical: []string{"notify", "email", "smtp_port"}},
	{legacy: []string{"server", "email", "smtp", "username"}, canonical: []string{"notify", "email", "smtp_username"}},
	{legacy: []string{"server", "email", "smtp", "password"}, canonical: []string{"notify", "email", "smtp_password"}},
	{legacy: []string{"server", "email", "smtp", "tls"}, canonical: []string{"notify", "email", "smtp_tls"}},
	{legacy: []string{"server", "email", "from_name"}, canonical: []string{"notify", "email", "from_name"}},
	{legacy: []string{"server", "email", "from_email"}, canonical: []string{"notify", "email", "from_email"}},
}

func moveLegacyCanonicalPaths(data []byte) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return data, false, nil
	}
	root := document.Content[0]
	changed := false
	for _, migration := range canonicalPathMigrations {
		moved, err := moveConfigNodePath(root, migration.legacy, migration.canonical, false)
		if err != nil {
			return nil, false, err
		}
		changed = changed || moved
	}
	movedRateLimit, err := moveLegacyRateLimitNode(root)
	if err != nil {
		return nil, false, err
	}
	changed = changed || movedRateLimit
	if !changed {
		return data, false, nil
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return nil, false, err
	}
	return updated, true, nil
}

func moveLegacyRateLimitNode(root *yaml.Node) (bool, error) {
	legacyParent, legacyIndex := configNodePath(root, []string{"rate_limit"})
	if legacyParent == nil || legacyIndex < 0 {
		return false, nil
	}
	legacy := legacyParent.Content[legacyIndex+1]
	if legacy.Kind != yaml.MappingNode {
		return false, fmt.Errorf("legacy rate_limit must be a mapping")
	}
	limitParent, limitIndex := configNodePath(root, []string{"limit"})
	var limit *yaml.Node
	if limitParent == nil {
		limit = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "limit"}, limit)
	} else if limitIndex >= 0 {
		limit = limitParent.Content[limitIndex+1]
	} else {
		return false, fmt.Errorf("limit must be a mapping")
	}
	if limit.Kind != yaml.MappingNode {
		return false, fmt.Errorf("limit must be a mapping")
	}
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key, value := legacy.Content[index], legacy.Content[index+1]
		if key.Value == "auth" {
			continue
		}
		foundIndex := -1
		for limitIndex := 0; limitIndex+1 < len(limit.Content); limitIndex += 2 {
			if limit.Content[limitIndex].Value == key.Value {
				foundIndex = limitIndex
				break
			}
		}
		if foundIndex < 0 {
			limit.Content = append(limit.Content, key, value)
		} else {
			mergeMissingYAMLMapping(limit.Content[foundIndex+1], value)
		}
	}
	removeConfigNode(legacyParent, legacyIndex)
	return true, nil
}

func mergeMissingYAMLMapping(target, source *yaml.Node) {
	if target == nil || source == nil || target.Kind != yaml.MappingNode || source.Kind != yaml.MappingNode {
		return
	}
	for sourceIndex := 0; sourceIndex+1 < len(source.Content); sourceIndex += 2 {
		key, value := source.Content[sourceIndex], source.Content[sourceIndex+1]
		foundIndex := -1
		for targetIndex := 0; targetIndex+1 < len(target.Content); targetIndex += 2 {
			if target.Content[targetIndex].Value == key.Value {
				foundIndex = targetIndex
				break
			}
		}
		if foundIndex < 0 {
			target.Content = append(target.Content, key, value)
		} else {
			mergeMissingYAMLMapping(target.Content[foundIndex+1], value)
		}
	}
}

func decodeCanonicalConfigPaths(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return data, nil
	}
	root := document.Content[0]
	for _, migration := range canonicalPathMigrations {
		if migration.canonical[0] == "tor" {
			continue
		}
		if _, err := moveConfigNodePath(root, migration.canonical, migration.legacy, true); err != nil {
			return nil, err
		}
	}
	if _, err := moveConfigNodePath(root, []string{"auth", "password_reset_ttl"}, []string{"server", "auth", "password_reset_ttl"}, false); err != nil {
		return nil, err
	}
	return yaml.Marshal(&document)
}

func moveConfigNodePath(root *yaml.Node, source, destination []string, sourceWins bool) (bool, error) {
	sourceParent, sourceIndex := configNodePath(root, source)
	if sourceParent == nil {
		return false, nil
	}
	sourceValue := sourceParent.Content[sourceIndex+1]
	destinationParent, destinationIndex := configNodePath(root, destination)
	if destinationParent == nil {
		var err error
		destinationParent, err = ensureConfigNodePath(root, destination[:len(destination)-1])
		if err != nil {
			return false, err
		}
		destinationKey := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: destination[len(destination)-1]}
		destinationParent.Content = append(destinationParent.Content, destinationKey, sourceValue)
	} else if destinationIndex >= 0 {
		if sourceWins {
			destinationParent.Content[destinationIndex+1] = sourceValue
		}
	} else {
		return false, nil
	}
	removeConfigNode(sourceParent, sourceIndex)
	pruneEmptyConfigNodePath(root, source[:len(source)-1])
	return true, nil
}

func configNodePath(root *yaml.Node, path []string) (*yaml.Node, int) {
	node := root
	for index, part := range path {
		if node == nil || node.Kind != yaml.MappingNode {
			return nil, -1
		}
		found := -1
		for entry := 0; entry+1 < len(node.Content); entry += 2 {
			if node.Content[entry].Value == part {
				found = entry
				break
			}
		}
		if found < 0 {
			return nil, -1
		}
		if index == len(path)-1 {
			return node, found
		}
		node = node.Content[found+1]
	}
	return nil, -1
}

func ensureConfigNodePath(root *yaml.Node, path []string) (*yaml.Node, error) {
	node := root
	for _, part := range path {
		if node.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("configuration path crosses non-mapping value at %q", part)
		}
		found := -1
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == part {
				found = index
				break
			}
		}
		if found < 0 {
			child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			node.Content = append(node.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part}, child)
			node = child
			continue
		}
		node = node.Content[found+1]
	}
	return node, nil
}

func removeConfigNode(parent *yaml.Node, index int) {
	parent.Content = append(parent.Content[:index], parent.Content[index+2:]...)
}

func pruneEmptyConfigNodePath(root *yaml.Node, path []string) {
	nodes := []*yaml.Node{root}
	indexes := make([]int, 0, len(path))
	node := root
	for _, part := range path {
		if node.Kind != yaml.MappingNode {
			return
		}
		found := -1
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == part {
				found = index
				break
			}
		}
		if found < 0 {
			return
		}
		indexes = append(indexes, found)
		node = node.Content[found+1]
		nodes = append(nodes, node)
	}
	for index := len(path) - 1; index >= 0; index-- {
		child := nodes[index+1]
		if child.Kind != yaml.MappingNode || len(child.Content) != 0 {
			return
		}
		removeConfigNode(nodes[index], indexes[index])
	}
}

func warnLegacyCanonicalConfigPath(path string) {
	legacyCanonicalPathWarning.Do(func() {
		log.Printf("WARN: configuration file %s is read-only; legacy config paths are being used for this run", path)
	})
}

func configDropInDirectories(configDir string) []string {
	return []string{effectiveConfigDropInDirectory(configDir)}
}

func effectiveConfigDropInDirectory(configDir string) string {
	serverDir := filepath.Join(configDir, configDropInDirectory)
	if _, err := os.Lstat(serverDir); err == nil || !os.IsNotExist(err) {
		return serverDir
	}
	legacyDir := filepath.Join(configDir, legacyConfigDropInDirectory)
	if _, err := os.Lstat(legacyDir); err == nil {
		return legacyDir
	}
	return serverDir
}

// migrateLegacyConfigDropIns renames the previous yaml.d layout once, keeping
// the legacy directory active when the config mount is read-only.
func migrateLegacyConfigDropIns(configDir string) error {
	legacyDir := filepath.Join(configDir, legacyConfigDropInDirectory)
	serverDir := filepath.Join(configDir, configDropInDirectory)
	_, serverErr := os.Lstat(serverDir)
	_, legacyErr := os.Lstat(legacyDir)
	if serverErr != nil && !os.IsNotExist(serverErr) {
		return fmt.Errorf("inspect config drop-in directory: %w", serverErr)
	}
	if legacyErr != nil && !os.IsNotExist(legacyErr) {
		return fmt.Errorf("inspect legacy config drop-in directory: %w", legacyErr)
	}
	if serverErr == nil {
		if legacyErr == nil {
			log.Printf("WARN: ignoring legacy config drop-in directory %s because %s exists", legacyDir, serverDir)
		}
		return nil
	}
	if os.IsNotExist(legacyErr) {
		return nil
	}
	if info, err := os.Stat(legacyDir); err != nil || !info.IsDir() {
		if err != nil {
			return fmt.Errorf("inspect legacy config drop-in directory: %w", err)
		}
		return fmt.Errorf("legacy config drop-in path %s is not a directory", legacyDir)
	}
	if err := renameConfigDropInFn(legacyDir, serverDir); err == nil {
		return nil
	} else if isReadOnlyConfigDirectoryError(err) {
		log.Printf("WARN: config directory is read-only; using legacy drop-in directory %s as %s: %v", legacyDir, serverDir, err)
		return nil
	} else {
		return fmt.Errorf("rename legacy config drop-in directory to server.d: %w", err)
	}
}

func isReadOnlyConfigDirectoryError(err error) bool {
	return os.IsPermission(err) || strings.Contains(strings.ToLower(err.Error()), "read-only file system") || strings.Contains(strings.ToLower(err.Error()), "read-only filesystem")
}

func moveLegacyDatabaseSettings(data []byte) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return data, false, nil
	}
	root := document.Content[0]
	legacyIndex, serverIndex := -1, -1
	for index := 0; index+1 < len(root.Content); index += 2 {
		switch root.Content[index].Value {
		case "database":
			legacyIndex = index
		case "server":
			serverIndex = index
		}
	}
	if legacyIndex < 0 {
		return data, false, nil
	}
	legacyKey := root.Content[legacyIndex]
	legacy := root.Content[legacyIndex+1]
	if legacy.Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("legacy database config must be a mapping")
	}
	var server *yaml.Node
	if serverIndex >= 0 {
		server = root.Content[serverIndex+1]
		if server.Kind != yaml.MappingNode {
			return nil, false, fmt.Errorf("server config must be a mapping")
		}
	} else {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	var database *yaml.Node
	for index := 0; index+1 < len(server.Content); index += 2 {
		if server.Content[index].Value == "database" {
			database = server.Content[index+1]
			break
		}
	}
	if database == nil {
		database = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		databaseKey := *legacyKey
		databaseKey.Value = "database"
		server.Content = append(server.Content,
			&databaseKey, database)
	} else if database.Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("server.database config must be a mapping")
	}
	appendIfMissing := func(sourceKey *yaml.Node, value *yaml.Node) {
		key := sourceKey.Value
		if key == "type" {
			key = "driver"
		}
		for index := 0; index+1 < len(database.Content); index += 2 {
			if database.Content[index].Value == key {
				return
			}
		}
		movedKey := *sourceKey
		movedKey.Value = key
		database.Content = append(database.Content, &movedKey, value)
	}
	legacyHasDriver := false
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		if legacy.Content[index].Value == "driver" {
			legacyHasDriver = true
			break
		}
	}
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key, value := legacy.Content[index], legacy.Content[index+1]
		if key.Value == "primary" {
			if value.Kind != yaml.MappingNode {
				return nil, false, fmt.Errorf("legacy database.primary config must be a mapping")
			}
			for primaryIndex := 0; primaryIndex+1 < len(value.Content); primaryIndex += 2 {
				primaryKey := value.Content[primaryIndex]
				if primaryKey.Value == "type" && legacyHasDriver {
					continue
				}
				appendIfMissing(primaryKey, value.Content[primaryIndex+1])
			}
			continue
		}
		if key.Value == "type" && legacyHasDriver {
			continue
		}
		appendIfMissing(key, value)
	}
	root.Content = append(root.Content[:legacyIndex], root.Content[legacyIndex+2:]...)
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return nil, false, err
	}
	return updated, true, nil
}

func migrateConfigFileInPlace(path string, original, updated []byte) error {
	backupPath := path + ".bak"
	if err := replaceConfigDropIn(backupPath, original); err != nil {
		return fmt.Errorf("write migration backup %s: %w", backupPath, err)
	}
	if err := replaceConfigDropIn(path, updated); err != nil {
		return fmt.Errorf("rewrite migrated config %s: %w", path, err)
	}
	return nil
}

func loadDropInConfigs(configDir string, cfg *Config) {
	dropInDir := effectiveConfigDropInDirectory(configDir)
	dropInDir, err := filepath.Abs(dropInDir)
	if err != nil {
		log.Printf("WARN: cannot resolve config drop-in directory: %v", err)
		return
	}
	info, err := os.Stat(dropInDir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("WARN: cannot inspect config drop-in directory %s: %v", dropInDir, err)
		return
	}
	if !info.IsDir() {
		log.Printf("WARN: config drop-in path %s is not a directory", dropInDir)
		return
	}
	ignore, err := prepareConfigDropInDirectory(dropInDir)
	if err != nil {
		log.Printf("WARN: cannot prepare config drop-in directory %s: %v", dropInDir, err)
		return
	}
	if ignore {
		log.Printf("ERROR: ignoring config drop-in directory %s because its permissions cannot be secured", dropInDir)
		return
	}

	entries, err := os.ReadDir(dropInDir)
	if err != nil {
		log.Printf("WARN: cannot read config drop-in directory %s: %v", dropInDir, err)
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if !isConfigDropInName(name) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		isLink := entry.Type()&os.ModeSymlink != 0
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			log.Printf("WARN: cannot resolve config drop-in %s: %v", name, err)
			continue
		}
		fileInfo, err := os.Stat(resolved)
		if err != nil || !fileInfo.Mode().IsRegular() {
			log.Printf("WARN: ignoring non-regular config drop-in %s", name)
			continue
		}
		ignore, err := prepareConfigDropInFile(resolved, isLink)
		if err != nil {
			log.Printf("WARN: cannot prepare config drop-in %s: %v", name, err)
			continue
		}
		if ignore {
			log.Printf("ERROR: ignoring config drop-in %s because its permissions cannot be secured", name)
			continue
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			log.Printf("WARN: cannot read config drop-in %s: %v", name, err)
			continue
		}
		migrated, changed, migrationErr := moveLegacyDatabaseSettings(data)
		if migrationErr != nil {
			log.Printf("WARN: cannot migrate legacy database settings in %s: %v", name, migrationErr)
		} else if changed {
			if isLink {
				log.Printf("WARN: cannot migrate legacy database settings in symlinked config drop-in %s; using them for this run", name)
			} else if err := migrateConfigFileInPlaceFn(resolved, data, migrated); err != nil {
				log.Printf("WARN: cannot migrate legacy database settings in %s; using them for this run: %v", name, err)
			} else {
				data = migrated
			}
		}
		migrated, changed, migrationErr = moveLegacyCanonicalPaths(data)
		if migrationErr != nil {
			log.Printf("WARN: cannot migrate canonical config paths in %s: %v", name, migrationErr)
		} else if changed {
			if isLink {
				warnLegacyCanonicalConfigPath(name)
			} else if err := migrateConfigFileInPlaceFn(resolved, data, migrated); err != nil {
				if isReadOnlyConfigDirectoryError(err) {
					warnLegacyCanonicalConfigPath(name)
				} else {
					log.Printf("WARN: cannot migrate canonical config paths in %s: %v", name, err)
				}
			} else {
				data = migrated
			}
		}
		data, err = decodeCanonicalConfigPaths(data)
		if err != nil {
			log.Printf("WARN: cannot decode canonical config paths in %s: %v", name, err)
			continue
		}
		data, err = sanitizePrivacyLayer(data, cfg.Server.Privacy, name)
		if err != nil {
			log.Printf("WARN: ignoring invalid config drop-in %s: %v", name, err)
			continue
		}
		candidate, err := cloneConfig(cfg)
		if err == nil {
			err = yaml.Unmarshal(data, candidate)
		}
		if err == nil {
			err = fallbackInvalidPrivacySettings(candidate, cfg, name)
		}
		if err != nil {
			log.Printf("WARN: ignoring invalid config drop-in %s: %v", name, err)
			continue
		}
		*cfg = *candidate
		log.Printf("Loaded config drop-in: %s", name)
	}
}

func removeOperatorTokenFromDropIns(configDir string) error {
	for _, dropInDir := range configDropInDirectories(configDir) {
		entries, err := os.ReadDir(dropInDir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read config drop-in directory: %w", err)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if !isConfigDropInName(entry.Name()) {
				continue
			}
			path := filepath.Join(dropInDir, entry.Name())
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				continue
			}
			data, err := os.ReadFile(resolved)
			if err != nil {
				return fmt.Errorf("read config drop-in %s: %w", entry.Name(), err)
			}
			var document yaml.Node
			if err := yaml.Unmarshal(data, &document); err != nil {
				continue
			}
			if !removeOperatorTokenNode(&document) {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to update symlinked configuration file %s", path)
			}
			updated, err := yaml.Marshal(&document)
			if err != nil {
				return fmt.Errorf("marshal config drop-in %s: %w", entry.Name(), err)
			}
			if err := replaceConfigDropIn(resolved, updated); err != nil {
				return fmt.Errorf("rewrite config drop-in %s: %w", entry.Name(), err)
			}
		}
	}
	return nil
}

func removeOperatorTokenNode(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.DocumentNode {
		changed := false
		for _, child := range node.Content {
			if removeOperatorTokenNode(child) {
				changed = true
			}
		}
		return changed
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Value != "server" || value.Kind != yaml.MappingNode {
			continue
		}
		for nested := 0; nested+1 < len(value.Content); nested += 2 {
			if value.Content[nested].Value == "token" {
				value.Content = append(value.Content[:nested], value.Content[nested+2:]...)
				changed = true
				nested -= 2
			}
		}
	}
	return changed
}

func replaceConfigDropIn(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create config file directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".secret-migration-*.yml")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := enforcePrivatePath(temporaryPath, false); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary configuration file: %w", err)
	}
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace drop-in: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open config directory for sync: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync config directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close config directory: %w", err)
	}
	return nil
}

func isConfigDropInName(name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
		return false
	}
	extension := strings.ToLower(filepath.Ext(name))
	return extension == ".yml" || extension == ".yaml"
}

// trackingSettingOwner returns the file that supplies the effective
// server.tracking setting after drop-ins are merged in filename order.
func trackingSettingOwner(configDir string) (string, error) {
	return configPathOwner(configDir, []string{"server", "tracking"}, "server.yml")
}

func userRegistrationModeOwner(configDir string) (string, error) {
	return configPathOwner(configDir, []string{"server", "users", "registration", "mode"}, "server.yml")
}

func usersEnabledOwner(configDir string) (string, error) {
	return configPathOwner(configDir, []string{"server", "users", "enabled"}, "server.yml")
}

func userEmailVerificationOwner(configDir string) (string, error) {
	return configPathOwner(configDir, []string{"server", "users", "registration", "require_email_verification"}, "server.yml")
}

func configPathOwner(configDir string, keyPath []string, defaultOwner string) (string, error) {
	owner := ""
	serverFile := filepath.Join(configDir, "server.yml")
	if data, err := os.ReadFile(serverFile); err == nil && hasConfigPath(data, keyPath...) {
		owner = "server.yml"
	} else if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("read server config ownership: %w", err)
	}

	dropInDir := effectiveConfigDropInDirectory(configDir)
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("read config drop-in ownership: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if !isConfigDropInName(name) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			continue
		}
		if hasConfigPath(data, keyPath...) {
			owner = filepath.ToSlash(filepath.Join(filepath.Base(dropInDir), name))
		}
	}
	if owner == "" {
		owner = defaultOwner
	}
	return owner, nil
}

func hasConfigPath(data []byte, path ...string) bool {
	var current interface{}
	if err := yaml.Unmarshal(data, &current); err != nil {
		return false
	}
	for _, segment := range path {
		values, ok := current.(map[string]interface{})
		if !ok {
			return false
		}
		var exists bool
		current, exists = values[segment]
		if !exists {
			return false
		}
	}
	return true
}

// WriteConfigPath updates one configuration key in the file that currently
// supplies it. Set remove to delete the requested key.
func (cfg *Config) WriteConfigPath(keyPath []string, value any, remove bool) error {
	if strings.TrimSpace(cfg.ConfigDir) == "" || len(keyPath) == 0 {
		return fmt.Errorf("configuration directory and key path are required")
	}
	key := strings.Join(keyPath, ".")
	if cfg.sharedSettingWriter != nil && !isNodeLocalClusterSetting(key) {
		if remove {
			current, ok := configValueAtPath(reflect.ValueOf(cfg), keyPath)
			if !ok {
				return fmt.Errorf("cannot resolve the default value for shared setting %q", key)
			}
			value = current
		}
		if err := cfg.sharedSettingWriter.WriteSharedSetting(key, value); err != nil {
			return err
		}
		return cfg.sharedSettingWriter.SyncSharedSettings()
	}
	owner, err := configPathOwner(cfg.ConfigDir, keyPath, "server.yml")
	if err != nil {
		return err
	}
	path := filepath.Join(cfg.ConfigDir, filepath.FromSlash(owner))
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 && owner != "server.yml" {
		return fmt.Errorf("refusing to write symlinked configuration file %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect configuration file %s: %w", path, err)
	}
	path, err = resolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve configuration file %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read configuration file %s: %w", path, err)
	}
	document := yaml.Node{Kind: yaml.DocumentNode}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if len(data) != 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse configuration file %s: %w", path, err)
		}
		if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("configuration file %s must contain a mapping", path)
		}
		root = document.Content[0]
	} else {
		document.Content = []*yaml.Node{root}
	}
	if err := setConfigNodePath(root, keyPath, value, remove); err != nil {
		return err
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("marshal configuration file %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create configuration directory for %s: %w", path, err)
	}
	if err := replaceConfigDropIn(path, updated); err != nil {
		return fmt.Errorf("write configuration file %s: %w", path, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("protect configuration file %s: %w", path, err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open configuration directory for sync: %w", err)
	}
	if err := directory.Sync(); err != nil {
		if closeErr := directory.Close(); closeErr != nil {
			return fmt.Errorf("sync configuration directory: %w (close: %v)", err, closeErr)
		}
		return fmt.Errorf("sync configuration directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close configuration directory: %w", err)
	}
	return nil
}

func configValueAtPath(value reflect.Value, path []string) (any, bool) {
	for _, segment := range path {
		for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
			if value.IsNil() {
				return nil, false
			}
			value = value.Elem()
		}
		if !value.IsValid() {
			return nil, false
		}
		switch value.Kind() {
		case reflect.Struct:
			matched := false
			for index := 0; index < value.NumField(); index++ {
				field := value.Type().Field(index)
				tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
				if tag == segment {
					value = value.Field(index)
					matched = true
					break
				}
			}
			if !matched {
				return nil, false
			}
		case reflect.Map:
			if value.Type().Key().Kind() != reflect.String {
				return nil, false
			}
			value = value.MapIndex(reflect.ValueOf(segment).Convert(value.Type().Key()))
			if !value.IsValid() {
				return nil, false
			}
		case reflect.Slice, reflect.Array:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= value.Len() {
				return nil, false
			}
			value = value.Index(index)
		default:
			return nil, false
		}
	}
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return nil, true
		}
		value = value.Elem()
	}
	if !value.IsValid() || !value.CanInterface() {
		return nil, false
	}
	return value.Interface(), true
}

func setConfigNodePath(node *yaml.Node, path []string, value any, remove bool) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("configuration path crosses a non-mapping value")
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			if remove {
				node.Content = append(node.Content[:index], node.Content[index+2:]...)
				return nil
			}
			encoded, err := yaml.Marshal(value)
			if err != nil {
				return err
			}
			var replacement yaml.Node
			if err := yaml.Unmarshal(encoded, &replacement); err != nil || len(replacement.Content) != 1 {
				return fmt.Errorf("encode configuration value")
			}
			updated := replacement.Content[0]
			updated.HeadComment = node.Content[index+1].HeadComment
			updated.LineComment = node.Content[index+1].LineComment
			updated.FootComment = node.Content[index+1].FootComment
			node.Content[index+1] = updated
			return nil
		}
		return setConfigNodePath(node.Content[index+1], path[1:], value, remove)
	}
	if remove {
		return nil
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}
	if len(path) > 1 {
		child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if err := setConfigNodePath(child, path[1:], value, false); err != nil {
			return err
		}
		node.Content = append(node.Content, key, child)
		return nil
	}
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	var replacement yaml.Node
	if err := yaml.Unmarshal(encoded, &replacement); err != nil || len(replacement.Content) != 1 {
		return fmt.Errorf("encode configuration value")
	}
	node.Content = append(node.Content, key, replacement.Content[0])
	return nil
}

// TrackingSettingOwner reports the configuration file that owns tracking.
func (cfg *Config) TrackingSettingOwner() (string, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	return trackingSettingOwner(cfg.ConfigDir)
}

// UserRegistrationModeOwner reports which configuration file supplies the
// effective server.users.registration.mode setting.
func (cfg *Config) UserRegistrationModeOwner() (string, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	return userRegistrationModeOwner(cfg.ConfigDir)
}

// UsersEnabledOwner reports which configuration file supplies the effective
// server.users.enabled setting.
func (cfg *Config) UsersEnabledOwner() (string, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	return usersEnabledOwner(cfg.ConfigDir)
}

// UserEmailVerificationOwner reports which configuration file supplies the
// effective server.users.registration.require_email_verification setting.
func (cfg *Config) UserEmailVerificationOwner() (string, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	return userEmailVerificationOwner(cfg.ConfigDir)
}

// PublicOriginOwner reports which configuration file supplies server.public_origin.
func (cfg *Config) PublicOriginOwner() (string, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	return configPathOwner(cfg.ConfigDir, []string{"server", "public_origin"}, "server.yml")
}

// ConfigPathOwner reports the configuration file that supplies a key's effective value.
func (cfg *Config) ConfigPathOwner(keyPath []string) (string, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	if len(keyPath) == 0 {
		return "", fmt.Errorf("configuration key path is required")
	}
	return configPathOwner(cfg.ConfigDir, keyPath, "server.yml")
}

func cloneConfig(cfg *Config) (*Config, error) {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal current config: %w", err)
	}
	clone := &Config{
		ConfigDir: cfg.ConfigDir,
		DataDir:   cfg.DataDir,
		CacheDir:  cfg.CacheDir,
		LogDir:    cfg.LogDir,
		BackupDir: cfg.BackupDir,
	}
	if err := yaml.Unmarshal(data, clone); err != nil {
		return nil, fmt.Errorf("clone current config: %w", err)
	}
	return clone, nil
}
