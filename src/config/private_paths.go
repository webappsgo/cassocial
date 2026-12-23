package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type privatePath struct {
	path      string
	directory bool
	create    bool
}

func privatePaths(cfg *Config) []privatePath {
	return []privatePath{
		{path: filepath.Join(cfg.ConfigDir, "ssl"), directory: true, create: true},
		{path: filepath.Join(cfg.ConfigDir, "security"), directory: true, create: true},
		{path: filepath.Join(cfg.ConfigDir, "server.d"), directory: true},
		{path: filepath.Join(cfg.ConfigDir, "tor"), directory: true, create: true},
		{path: filepath.Join(cfg.ConfigDir, "i2p"), directory: true, create: true},
		{path: filepath.Join(cfg.DataDir, "assets"), directory: true, create: true},
		{path: filepath.Join(cfg.DataDir, "security"), directory: true, create: true},
		{path: filepath.Join(cfg.DataDir, "tor"), directory: true, create: true},
		{path: filepath.Join(cfg.DataDir, "tor", "site"), directory: true, create: true},
		{path: filepath.Join(cfg.ConfigDir, "server.yml")},
		{path: filepath.Join(cfg.ConfigDir, "secrets.yml")},
		{path: filepath.Join(cfg.ConfigDir, "secrets.yml.new")},
		{path: filepath.Join(cfg.ConfigDir, "setup_token.txt")},
	}
}

func enforcePrivatePaths(cfg *Config) error {
	for _, target := range privatePaths(cfg) {
		if target.directory && !target.create {
			if _, err := os.Lstat(target.path); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return fmt.Errorf("%s: inspect private directory: %w", target.path, err)
			}
		}
		if err := enforcePrivatePath(target.path, target.directory); err != nil {
			return fmt.Errorf("%s: %w", target.path, err)
		}
	}
	return nil
}

// ProtectPrivatePath applies the same platform-specific ownership and access
// controls used during startup to a sensitive path created at runtime.
func ProtectPrivatePath(path string, directory bool) error {
	return enforcePrivatePath(path, directory)
}

func existingPrivateFile(path string) (string, bool, error) {
	resolved, err := resolvePathForWrite(path)
	if err != nil {
		return "", false, err
	}
	info, err := os.Stat(resolved)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("expected a regular file, got %s", info.Mode().Type())
	}
	return resolved, true, nil
}

// ResolvePathForWrite resolves app-path symlinks, including a dangling final
// link, so callers can create or update the target without replacing the link.
func ResolvePathForWrite(path string) (string, error) {
	return resolvePathForWrite(path)
}

func resolvePathForWrite(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool)
	for {
		volume := filepath.VolumeName(absolute)
		root := volume + string(filepath.Separator)
		rest := strings.TrimLeft(strings.TrimPrefix(absolute, root), string(filepath.Separator))
		if volume != "" && !strings.HasPrefix(absolute, root) {
			root = volume
		}
		current := root
		segments := strings.Split(rest, string(filepath.Separator))
		restarted := false
		for index, segment := range segments {
			if segment == "" || segment == "." {
				continue
			}
			candidate := filepath.Join(current, segment)
			info, statErr := os.Lstat(candidate)
			if os.IsNotExist(statErr) {
				for _, remaining := range segments[index+1:] {
					candidate = filepath.Join(candidate, remaining)
				}
				return filepath.Clean(candidate), nil
			}
			if statErr != nil {
				return "", statErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if seen[candidate] {
					return "", fmt.Errorf("symlink loop at %s", candidate)
				}
				seen[candidate] = true
				target, readErr := os.Readlink(candidate)
				if readErr != nil {
					return "", readErr
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(current, target)
				}
				for _, remaining := range segments[index+1:] {
					target = filepath.Join(target, remaining)
				}
				absolute = filepath.Clean(target)
				restarted = true
				break
			}
			current = candidate
		}
		if !restarted {
			return filepath.Clean(current), nil
		}
	}
}
