package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestDecideClusterAssetSync(t *testing.T) {
	oldContents := []byte("old image")
	newContents := []byte("new image")
	oldFingerprint := fingerprintClusterAsset(oldContents, true)
	newFingerprint := fingerprintClusterAsset(newContents, true)
	missingFingerprint := clusterAssetFingerprint{}

	tests := []struct {
		name        string
		previous    clusterAssetBaseline
		hadPrevious bool
		row         clusterAssetRow
		hasRow      bool
		local       clusterAssetFingerprint
		want        clusterAssetSyncDecision
	}{
		{
			name:  "new local image is written",
			row:   clusterAssetRow{},
			local: newFingerprint,
			want:  clusterAssetWriteLocal,
		},
		{
			name:        "local content change uses the observed revision",
			previous:    clusterAssetBaseline{revision: 4, local: oldFingerprint},
			hadPrevious: true,
			row:         clusterAssetRow{revision: 4, contentType: "image/png", digest: sha256.Sum256(oldContents)},
			hasRow:      true,
			local:       newFingerprint,
			want:        clusterAssetWriteLocal,
		},
		{
			name:        "remote revision wins over local content change",
			previous:    clusterAssetBaseline{revision: 4, local: oldFingerprint},
			hadPrevious: true,
			row:         clusterAssetRow{revision: 5, contentType: "image/png", contents: newContents, digest: sha256.Sum256(newContents)},
			hasRow:      true,
			local:       oldFingerprint,
			want:        clusterAssetApplyRemote,
		},
		{
			name:        "remote tombstone removes local content",
			previous:    clusterAssetBaseline{revision: 4, local: oldFingerprint},
			hadPrevious: true,
			row:         clusterAssetRow{revision: 5, deleted: true},
			hasRow:      true,
			local:       oldFingerprint,
			want:        clusterAssetApplyRemote,
		},
		{
			name:        "local deletion writes a tombstone",
			previous:    clusterAssetBaseline{revision: 4, local: oldFingerprint},
			hadPrevious: true,
			row:         clusterAssetRow{revision: 4, contentType: "image/png", contents: oldContents, digest: sha256.Sum256(oldContents)},
			hasRow:      true,
			local:       missingFingerprint,
			want:        clusterAssetDeleteRemote,
		},
		{
			name:        "CAS conflict applies newer remote revision",
			previous:    clusterAssetBaseline{revision: 4, local: oldFingerprint},
			hadPrevious: true,
			row:         clusterAssetRow{revision: 6, contentType: "image/png", contents: []byte("winning image"), digest: sha256.Sum256([]byte("winning image"))},
			hasRow:      true,
			local:       newFingerprint,
			want:        clusterAssetApplyRemote,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := decideClusterAssetSync(test.previous, test.hadPrevious, test.row, test.hasRow, test.local); got != test.want {
				t.Fatalf("decision = %v, want %v", got, test.want)
			}
		})
	}
}

func TestClusterAssetSyncerReconcilesLocalRemoteAndConflictChanges(t *testing.T) {
	dataDir := t.TempDir()
	assetPath := filepath.Join(dataDir, "assets", "logo.png")
	if err := os.MkdirAll(filepath.Dir(assetPath), 0700); err != nil {
		t.Fatal(err)
	}
	initial := []byte("initial image")
	if err := os.WriteFile(assetPath, initial, 0600); err != nil {
		t.Fatal(err)
	}
	database := newFakeClusterAssetDatabase()
	database.setContent("logo.png", 1, "image/png", initial)
	syncer, err := newClusterAssetSyncer(database, dataDir, "node-a")
	if err != nil {
		t.Fatalf("newClusterAssetSyncer: %v", err)
	}

	localEdit := []byte("local image edit")
	if err := os.WriteFile(assetPath, localEdit, 0600); err != nil {
		t.Fatal(err)
	}
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatalf("sync local edit: %v", err)
	}
	if got := database.asset(t, "logo.png"); got.Revision != 2 || !fakeAssetRowHasContents(got.Value, localEdit) {
		t.Fatalf("local edit row = revision %d value %s", got.Revision, got.Value)
	}

	remoteEdit := []byte("remote image edit")
	database.setContent("logo.png", 3, "image/png", remoteEdit)
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatalf("sync remote edit: %v", err)
	}
	if got, err := os.ReadFile(assetPath); err != nil || string(got) != string(remoteEdit) {
		t.Fatalf("remote edit file = %q, %v", got, err)
	}

	if err := os.Remove(assetPath); err != nil {
		t.Fatal(err)
	}
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatalf("sync local removal: %v", err)
	}
	if got := database.asset(t, "logo.png"); got.Revision != 4 || got.Value != `{"deleted":true}` {
		t.Fatalf("local removal row = revision %d value %s", got.Revision, got.Value)
	}

	recreated := []byte("recreated image")
	if err := os.WriteFile(assetPath, recreated, 0600); err != nil {
		t.Fatal(err)
	}
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatalf("sync local recreation: %v", err)
	}
	if got := database.asset(t, "logo.png"); got.Revision != 5 || !fakeAssetRowHasContents(got.Value, recreated) {
		t.Fatalf("local recreation row = revision %d value %s", got.Revision, got.Value)
	}

	database.setTombstone("logo.png", 6)
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatalf("sync remote tombstone: %v", err)
	}
	if _, err := os.Stat(assetPath); !os.IsNotExist(err) {
		t.Fatalf("remote tombstone left local asset in place: %v", err)
	}

	winner := []byte("winning remote image")
	database.conflictNextWrite("logo.png", "image/png", winner)
	loser := []byte("stale local image")
	if err := os.WriteFile(assetPath, loser, 0600); err != nil {
		t.Fatal(err)
	}
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatalf("resolve CAS conflict: %v", err)
	}
	if got, err := os.ReadFile(assetPath); err != nil || string(got) != string(winner) {
		t.Fatalf("CAS conflict file = %q, %v", got, err)
	}
}

type fakeClusterAssetDatabase struct {
	mu           sync.Mutex
	rows         map[string]store.ClusterConfigEntry
	conflictName string
	conflictType string
	conflictData []byte
}

func newFakeClusterAssetDatabase() *fakeClusterAssetDatabase {
	return &fakeClusterAssetDatabase{rows: make(map[string]store.ClusterConfigEntry)}
}

func (database *fakeClusterAssetDatabase) ListClusterConfigEntries() ([]store.ClusterConfigEntry, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	entries := make([]store.ClusterConfigEntry, 0, len(database.rows))
	for _, entry := range database.rows {
		entries = append(entries, entry)
	}
	return entries, nil
}

func (database *fakeClusterAssetDatabase) WriteClusterAssetEntry(_ context.Context, name, contentType string, contents []byte, expected *int64, updatedBy string) (int64, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	key := "assets." + name
	current, exists := database.rows[key]
	if database.conflictName == name {
		database.conflictName = ""
		database.setContentLocked(name, current.Revision+1, database.conflictType, database.conflictData)
		return 0, store.ErrClusterConfigConflict
	}
	if expected == nil && exists || expected != nil && (!exists || current.Revision != *expected) {
		return 0, store.ErrClusterConfigConflict
	}
	revision := int64(1)
	if expected != nil {
		revision = current.Revision + 1
	}
	database.setContentLocked(name, revision, contentType, contents)
	return revision, nil
}

func (database *fakeClusterAssetDatabase) DeleteClusterAssetEntry(_ context.Context, name string, expected *int64, updatedBy string) (int64, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	key := "assets." + name
	current, exists := database.rows[key]
	if !exists || expected == nil || current.Revision != *expected {
		return 0, store.ErrClusterConfigConflict
	}
	revision := current.Revision + 1
	database.rows[key] = store.ClusterConfigEntry{Key: key, Value: `{"deleted":true}`, Revision: revision, UpdatedBy: updatedBy}
	return revision, nil
}

func (database *fakeClusterAssetDatabase) setContent(name string, revision int64, contentType string, contents []byte) {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.setContentLocked(name, revision, contentType, contents)
}

func (database *fakeClusterAssetDatabase) setContentLocked(name string, revision int64, contentType string, contents []byte) {
	digest := sha256.Sum256(contents)
	value, _ := json.Marshal(struct {
		ContentType string `json:"content_type"`
		SHA256      string `json:"sha256"`
		Data        string `json:"data"`
	}{contentType, hex.EncodeToString(digest[:]), base64.StdEncoding.EncodeToString(contents)})
	key := "assets." + name
	database.rows[key] = store.ClusterConfigEntry{Key: key, Value: string(value), Revision: revision, UpdatedBy: "node:remote"}
}

func (database *fakeClusterAssetDatabase) conflictNextWrite(name, contentType string, contents []byte) {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.conflictName = name
	database.conflictType = contentType
	database.conflictData = append([]byte(nil), contents...)
}

func (database *fakeClusterAssetDatabase) setTombstone(name string, revision int64) {
	database.mu.Lock()
	defer database.mu.Unlock()
	key := "assets." + name
	database.rows[key] = store.ClusterConfigEntry{Key: key, Value: `{"deleted":true}`, Revision: revision, UpdatedBy: "node:remote"}
}

func (database *fakeClusterAssetDatabase) asset(t *testing.T, name string) store.ClusterConfigEntry {
	t.Helper()
	database.mu.Lock()
	defer database.mu.Unlock()
	entry, exists := database.rows["assets."+name]
	if !exists {
		t.Fatalf("asset row %q is missing", name)
	}
	return entry
}

func fakeAssetRowHasContents(value string, contents []byte) bool {
	var row struct {
		Data string `json:"data"`
	}
	return json.Unmarshal([]byte(value), &row) == nil && row.Data == base64.StdEncoding.EncodeToString(contents)
}
