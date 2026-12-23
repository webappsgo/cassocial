package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/webappsgo/cassocial/src/server/store"
)

const clusterAssetMaximumSize = 256 * 1024

var clusterSyncAssetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

type clusterAssetRow struct {
	revision    int64
	deleted     bool
	contentType string
	contents    []byte
	digest      [32]byte
}

type clusterAssetFingerprint struct {
	present bool
	digest  [32]byte
}

type clusterAssetBaseline struct {
	revision    int64
	deleted     bool
	contentType string
	digest      [32]byte
	local       clusterAssetFingerprint
}

type clusterAssetSnapshot struct {
	rows    map[string]clusterAssetRow
	deleted map[string]struct{}
}

type clusterAssetDatabase interface {
	ListClusterConfigEntries() ([]store.ClusterConfigEntry, error)
	WriteClusterAssetEntry(context.Context, string, string, []byte, *int64, string) (int64, error)
	DeleteClusterAssetEntry(context.Context, string, *int64, string) (int64, error)
}

type clusterAssetSyncDecision uint8

const (
	clusterAssetNoChange clusterAssetSyncDecision = iota
	clusterAssetApplyRemote
	clusterAssetWriteLocal
	clusterAssetDeleteRemote
)

// ClusterAssetSyncer mirrors image files in this node's assets directory to
// the shared database and applies changes made by other nodes.
type ClusterAssetSyncer struct {
	db       clusterAssetDatabase
	dataDir  string
	nodeID   string
	mu       sync.Mutex
	baseline map[string]clusterAssetBaseline
}

// NewClusterAssetSyncer creates the per-node asset synchronizer.
func NewClusterAssetSyncer(db *store.DB, dataDir, nodeID string) (*ClusterAssetSyncer, error) {
	if db == nil || strings.TrimSpace(dataDir) == "" || strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("cluster asset sync requires a database, data directory and node ID")
	}
	switch db.Driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
	default:
		return nil, fmt.Errorf("cluster asset sync is unsupported for database driver %q", db.Driver)
	}
	return newClusterAssetSyncer(db, dataDir, nodeID)
}

func newClusterAssetSyncer(db clusterAssetDatabase, dataDir, nodeID string) (*ClusterAssetSyncer, error) {
	if db == nil || strings.TrimSpace(dataDir) == "" || strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("cluster asset sync requires a database, data directory and node ID")
	}
	syncer := &ClusterAssetSyncer{db: db, dataDir: dataDir, nodeID: nodeID, baseline: make(map[string]clusterAssetBaseline)}
	snapshot, err := syncer.readSnapshot(context.Background())
	if err != nil {
		return nil, fmt.Errorf("load cluster asset synchronization baseline: %w", err)
	}
	local, protected, err := readClusterAssetFiles(filepath.Join(dataDir, "assets"))
	if err != nil {
		return nil, fmt.Errorf("read cluster asset synchronization baseline: %w", err)
	}
	for name, row := range snapshot.rows {
		if _, skip := protected[name]; skip {
			continue
		}
		contents, present := local[name]
		if row.deleted && present || !row.deleted && (!present || sha256.Sum256(contents) != row.digest) {
			if err := syncer.applyRemote(name, row); err != nil {
				return nil, fmt.Errorf("apply cluster asset synchronization baseline: %w", err)
			}
			contents, present = row.contents, !row.deleted
		}
		syncer.baseline[name] = baselineForClusterAsset(row, fingerprintClusterAsset(contents, present))
	}
	return syncer, nil
}

// Sync reconciles one coherent srv_config read against the local asset files.
// A stale local update is never retried over a newer database revision.
func (syncer *ClusterAssetSyncer) Sync(ctx context.Context) error {
	if syncer == nil || syncer.db == nil {
		return errors.New("cluster asset syncer is unavailable")
	}
	syncer.mu.Lock()
	defer syncer.mu.Unlock()

	rows, err := syncer.readSnapshot(ctx)
	if err != nil {
		return err
	}
	local, protected, err := readClusterAssetFiles(filepath.Join(syncer.dataDir, "assets"))
	if err != nil {
		return err
	}
	if err := syncer.reconcile(ctx, rows, local, protected); err != nil {
		return err
	}
	return nil
}

func (syncer *ClusterAssetSyncer) readSnapshot(_ context.Context) (clusterAssetSnapshot, error) {
	entries, err := syncer.db.ListClusterConfigEntries()
	if err != nil {
		return clusterAssetSnapshot{}, fmt.Errorf("read shared asset rows: %w", err)
	}
	snapshot := clusterAssetSnapshot{rows: make(map[string]clusterAssetRow), deleted: make(map[string]struct{})}
	for _, entry := range entries {
		name, isAsset := strings.CutPrefix(entry.Key, "assets.")
		if !isAsset {
			continue
		}
		if !validClusterAssetName(name) {
			return clusterAssetSnapshot{}, fmt.Errorf("shared asset name %q is invalid", name)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(entry.Value), &fields); err != nil || fields == nil {
			return clusterAssetSnapshot{}, fmt.Errorf("shared asset %q is not a JSON object", name)
		}
		var value struct {
			ContentType string `json:"content_type"`
			SHA256      string `json:"sha256"`
			Data        string `json:"data"`
			Deleted     *bool  `json:"deleted"`
		}
		if err := json.Unmarshal([]byte(entry.Value), &value); err != nil {
			return clusterAssetSnapshot{}, fmt.Errorf("decode shared asset %q: %w", name, err)
		}
		row := clusterAssetRow{revision: entry.Revision, contentType: value.ContentType}
		if value.Deleted != nil && *value.Deleted && value.Data == "" {
			if len(fields) != 1 {
				return clusterAssetSnapshot{}, fmt.Errorf("shared asset tombstone %q has unexpected fields", name)
			}
			row.deleted = true
			snapshot.deleted[name] = struct{}{}
			snapshot.rows[name] = row
			continue
		}
		if value.ContentType == "" || value.SHA256 == "" || value.Data == "" || len(fields) != 3 {
			return clusterAssetSnapshot{}, fmt.Errorf("shared asset %q has an invalid content row", name)
		}
		contents, err := base64.StdEncoding.Strict().DecodeString(value.Data)
		if err != nil || len(contents) == 0 || len(contents) > clusterAssetMaximumSize {
			return clusterAssetSnapshot{}, fmt.Errorf("shared asset %q has invalid or oversized content", name)
		}
		digest := sha256.Sum256(contents)
		if !strings.EqualFold(value.SHA256, hex.EncodeToString(digest[:])) {
			return clusterAssetSnapshot{}, fmt.Errorf("shared asset %q checksum mismatch", name)
		}
		if err := validateClusterAsset(name, row.contentType, contents); err != nil {
			return clusterAssetSnapshot{}, fmt.Errorf("validate shared asset %q: %w", name, err)
		}
		row.contents = append([]byte(nil), contents...)
		row.digest = sha256.Sum256(contents)
		snapshot.rows[name] = row
	}
	return snapshot, nil
}

func (syncer *ClusterAssetSyncer) reconcile(ctx context.Context, snapshot clusterAssetSnapshot, local map[string][]byte, protected map[string]struct{}) error {
	names := make(map[string]struct{}, len(snapshot.rows)+len(local))
	for name := range snapshot.rows {
		names[name] = struct{}{}
	}
	for name := range local {
		names[name] = struct{}{}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)

	for _, name := range ordered {
		if _, skip := protected[name]; skip {
			continue
		}
		row, hasRow := snapshot.rows[name]
		contents, hasLocal := local[name]
		localFingerprint := fingerprintClusterAsset(contents, hasLocal)
		previous, hadPrevious := syncer.baseline[name]
		decision := decideClusterAssetSync(previous, hadPrevious, row, hasRow, localFingerprint)
		switch decision {
		case clusterAssetApplyRemote:
			if err := syncer.applyRemote(name, row); err != nil {
				return err
			}
			localFingerprint = fingerprintClusterAsset(row.contents, !row.deleted)
			syncer.baseline[name] = baselineForClusterAsset(row, localFingerprint)
		case clusterAssetWriteLocal:
			contentType := row.contentType
			if !hasRow || row.deleted || contentType == "" {
				contentType = detectClusterAssetContentType(name, contents)
			}
			if err := validateClusterAsset(name, contentType, contents); err != nil {
				return err
			}
			expected := row.revision
			var expectedRevision *int64
			if hasRow {
				expectedRevision = &expected
			}
			revision, err := syncer.db.WriteClusterAssetEntry(ctx, name, contentType, contents, expectedRevision, "node:"+syncer.nodeID)
			if errors.Is(err, store.ErrClusterConfigConflict) {
				return syncer.applyLatestAfterConflict(ctx, name)
			}
			if err != nil {
				return fmt.Errorf("write shared asset %q: %w", name, err)
			}
			updated := clusterAssetRow{revision: revision, contentType: contentType, contents: append([]byte(nil), contents...), digest: sha256.Sum256(contents)}
			syncer.baseline[name] = baselineForClusterAsset(updated, localFingerprint)
		case clusterAssetDeleteRemote:
			expected := row.revision
			revision, err := syncer.db.DeleteClusterAssetEntry(ctx, name, &expected, "node:"+syncer.nodeID)
			if errors.Is(err, store.ErrClusterConfigConflict) {
				return syncer.applyLatestAfterConflict(ctx, name)
			}
			if err != nil {
				return fmt.Errorf("delete shared asset %q: %w", name, err)
			}
			tombstone := clusterAssetRow{revision: revision, deleted: true}
			syncer.baseline[name] = baselineForClusterAsset(tombstone, clusterAssetFingerprint{})
		case clusterAssetNoChange:
			if hasRow {
				syncer.baseline[name] = baselineForClusterAsset(row, localFingerprint)
			}
		}
	}
	return nil
}

func decideClusterAssetSync(previous clusterAssetBaseline, hadPrevious bool, row clusterAssetRow, hasRow bool, local clusterAssetFingerprint) clusterAssetSyncDecision {
	if hasRow && (!hadPrevious || row.revision != previous.revision) {
		return clusterAssetApplyRemote
	}
	if !hasRow {
		if local.present {
			return clusterAssetWriteLocal

		}
		return clusterAssetNoChange
	}
	if !hadPrevious || local != previous.local {
		if local.present {
			return clusterAssetWriteLocal
		}
		if !row.deleted {
			return clusterAssetDeleteRemote
		}
	}
	return clusterAssetNoChange
}

func (syncer *ClusterAssetSyncer) applyRemote(name string, row clusterAssetRow) error {
	if row.deleted {
		if err := removeLocalClusterAsset(filepath.Join(syncer.dataDir, "assets"), name); err != nil {
			return fmt.Errorf("apply shared asset tombstone %q: %w", name, err)
		}
		return nil
	}
	if err := writeLocalClusterAsset(filepath.Join(syncer.dataDir, "assets"), name, row.contents); err != nil {
		return fmt.Errorf("apply shared asset %q: %w", name, err)
	}
	return nil
}

func (syncer *ClusterAssetSyncer) applyLatestAfterConflict(ctx context.Context, name string) error {
	snapshot, err := syncer.readSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("read current shared asset %q after CAS conflict: %w", name, err)
	}
	row, ok := snapshot.rows[name]
	if !ok {
		return fmt.Errorf("shared asset %q changed during synchronization and no current row exists", name)
	}
	if err := syncer.applyRemote(name, row); err != nil {
		return err
	}
	local := clusterAssetFingerprint{}
	if !row.deleted {
		local = fingerprintClusterAsset(row.contents, true)
	}
	syncer.baseline[name] = baselineForClusterAsset(row, local)
	return nil
}

func baselineForClusterAsset(row clusterAssetRow, local clusterAssetFingerprint) clusterAssetBaseline {
	return clusterAssetBaseline{
		revision: row.revision, deleted: row.deleted, contentType: row.contentType,
		digest: row.digest, local: local,
	}
}

func fingerprintClusterAsset(contents []byte, present bool) clusterAssetFingerprint {
	if !present {
		return clusterAssetFingerprint{}
	}
	return clusterAssetFingerprint{present: true, digest: sha256.Sum256(contents)}
}

func readClusterAssetFiles(directory string) (map[string][]byte, map[string]struct{}, error) {
	local := make(map[string][]byte)
	protected := make(map[string]struct{})
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return local, protected, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read asset directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !validClusterAssetName(name) {
			continue
		}
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, nil, fmt.Errorf("inspect asset %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			protected[name] = struct{}{}
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("asset %q is not a regular file", name)
		}
		if info.Size() < 1 || info.Size() > clusterAssetMaximumSize {
			return nil, nil, fmt.Errorf("asset %q must be between 1 byte and 256 KiB", name)
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("read asset %q: %w", name, err)
		}
		local[name] = contents
	}
	return local, protected, nil
}

func validClusterAssetName(name string) bool {
	return clusterSyncAssetName.MatchString(name) && name != "." && name != ".."
}

func clusterAssetContentType(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	case ".svg":
		return "image/svg+xml"
	default:
		return ""
	}
}

func detectClusterAssetContentType(name string, contents []byte) string {
	if contentType := clusterAssetContentType(name); contentType != "" {
		return contentType
	}
	detected := http.DetectContentType(contents)
	switch detected {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon":
		return detected
	default:
		trimmed := strings.TrimSpace(string(contents))
		if strings.HasPrefix(strings.ToLower(trimmed), "<svg") || strings.HasPrefix(strings.ToLower(trimmed), "<?xml") {
			return "image/svg+xml"
		}
		return ""
	}
}

func validateClusterAsset(name, contentType string, contents []byte) error {
	if !validClusterAssetName(name) || len(contents) == 0 || len(contents) > clusterAssetMaximumSize {
		return fmt.Errorf("asset %q has an invalid name or size", name)
	}
	if !supportedClusterAssetContentType(contentType) {
		return fmt.Errorf("asset %q has unsupported content type %q", name, contentType)
	}
	if contentType == "image/svg+xml" {
		return validateClusterBrandingSVG(contents)
	}
	return nil
}

func supportedClusterAssetContentType(contentType string) bool {
	switch contentType {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
		return true
	default:
		return false
	}
}

func validateClusterBrandingSVG(contents []byte) error {
	decoder := xml.NewDecoder(strings.NewReader(string(contents)))
	rootSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid SVG XML: %w", err)
		}
		switch value := token.(type) {
		case xml.Directive:
			return errors.New("SVG directives are not allowed")
		case xml.StartElement:
			if !rootSeen {
				if !strings.EqualFold(value.Name.Local, "svg") {
					return errors.New("SVG root element is missing")
				}
				rootSeen = true
			}
			if strings.EqualFold(value.Name.Local, "script") || strings.EqualFold(value.Name.Local, "foreignObject") {
				return fmt.Errorf("SVG element %q is not allowed", value.Name.Local)
			}
			for _, attribute := range value.Attr {
				name := strings.ToLower(attribute.Name.Local)
				if strings.HasPrefix(name, "on") {
					return fmt.Errorf("SVG event attribute %q is not allowed", attribute.Name.Local)
				}
				if (name == "href" || name == "src") && !strings.HasPrefix(strings.TrimSpace(attribute.Value), "#") {
					return fmt.Errorf("SVG external reference %q is not allowed", attribute.Name.Local)
				}
			}
		}
	}
	if !rootSeen {
		return errors.New("SVG root element is missing")
	}
	return nil
}

func writeLocalClusterAsset(directory, name string, contents []byte) error {
	if !validClusterAssetName(name) {
		return fmt.Errorf("asset name %q is invalid", name)
	}
	realDirectory, err := prepareClusterAssetDirectory(directory)
	if err != nil {
		return err
	}
	target := filepath.Join(realDirectory, name)
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to replace symlinked asset")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect asset destination: %w", err)
	}
	temporary, err := os.CreateTemp(realDirectory, ".asset-*.tmp")
	if err != nil {
		return fmt.Errorf("create asset temporary file: %w", err)
	}
	tempName := temporary.Name()
	defer func() { _ = os.Remove(tempName) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write asset temporary file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync asset temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close asset temporary file: %w", err)
	}
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to replace symlinked asset")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect asset destination: %w", err)
	}
	if err := os.Rename(tempName, target); err != nil {
		return fmt.Errorf("replace asset: %w", err)
	}
	return syncClusterAssetDirectory(realDirectory)
}

func removeLocalClusterAsset(directory, name string) error {
	if !validClusterAssetName(name) {
		return fmt.Errorf("asset name %q is invalid", name)
	}
	realDirectory, err := prepareClusterAssetDirectory(directory)
	if err != nil {
		return err
	}
	target := filepath.Join(realDirectory, name)
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect asset destination: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("refusing to remove a non-regular asset")
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("remove asset: %w", err)
	}
	return syncClusterAssetDirectory(realDirectory)
}

func prepareClusterAssetDirectory(directory string) (string, error) {
	info, err := os.Stat(directory)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return "", fmt.Errorf("create asset directory: %w", err)
		}
	} else if err != nil {
		return "", fmt.Errorf("inspect asset directory: %w", err)
	} else if !info.IsDir() {
		return "", errors.New("asset destination is not a directory")
	}
	realDirectory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", fmt.Errorf("resolve asset directory: %w", err)
	}
	info, err = os.Stat(realDirectory)
	if err != nil {
		return "", fmt.Errorf("inspect resolved asset directory: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("resolved asset destination is not a directory")
	}
	if err := os.Chmod(realDirectory, 0700); err != nil {
		return "", fmt.Errorf("protect asset directory: %w", err)
	}
	return realDirectory, nil
}

func syncClusterAssetDirectory(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open asset directory for sync: %w", err)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		return fmt.Errorf("sync asset directory: %w", err)
	}
	if err := handle.Close(); err != nil {
		return fmt.Errorf("close asset directory: %w", err)
	}
	return nil
}
