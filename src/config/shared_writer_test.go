package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteConfigPathPersistsSharedKeysThroughClusterWriter(t *testing.T) {
	configDir := t.TempDir()
	writer := &testSharedSettingWriter{}
	cfg := &Config{ConfigDir: configDir}
	cfg.SetSharedSettingWriter(writer)
	if err := cfg.WriteConfigPath([]string{"server", "branding", "title"}, "Updated", false); err != nil {
		t.Fatalf("WriteConfigPath: %v", err)
	}
	if writer.key != "server.branding.title" || writer.value != "Updated" || writer.writes != 1 || writer.syncs != 1 {
		t.Fatalf("shared writer state = %#v", writer)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("shared setting was written to server.yml: %v", err)
	}
}

func TestWriteConfigPathKeepsNodeLocalKeysOnTheirSourceFile(t *testing.T) {
	configDir := t.TempDir()
	writer := &testSharedSettingWriter{}
	cfg := &Config{ConfigDir: configDir}
	cfg.SetSharedSettingWriter(writer)
	if err := cfg.WriteConfigPath([]string{"server", "port"}, 8081, false); err != nil {
		t.Fatalf("WriteConfigPath: %v", err)
	}
	if writer.writes != 0 || writer.syncs != 0 {
		t.Fatalf("node-local setting reached shared writer: %#v", writer)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); err != nil {
		t.Fatalf("node-local setting was not written to server.yml: %v", err)
	}
}

type testSharedSettingWriter struct {
	key    string
	value  any
	writes int
	syncs  int
}

func (writer *testSharedSettingWriter) WriteSharedSetting(key string, value any) error {
	writer.key = key
	writer.value = value
	writer.writes++
	return nil
}

func (writer *testSharedSettingWriter) SyncSharedSettings() error {
	writer.syncs++
	return nil
}
