package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"

type trivySource struct{ Host, Repository, Tag string }

type trivyManifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	MediaType     string `json:"mediaType"`
	Layers        []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

type trivyMetadata struct {
	NextUpdate time.Time `json:"NextUpdate"`
}

// TrivyUpdater pulls the Trivy database layer through the OCI Distribution API.
type TrivyUpdater struct {
	DataDir    string
	Source     string
	Client     *http.Client
	Now        func() time.Time
	Logger     interface{ LogWarn(string, string) }
	mu         sync.Mutex
	warnedGone map[string]string
}

func NewTrivyUpdater(dataDir, source string, client *http.Client) *TrivyUpdater {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	} else if client.Timeout <= 0 {
		copy := *client
		copy.Timeout = 5 * time.Minute
		client = &copy
	}
	return &TrivyUpdater{DataDir: dataDir, Source: source, Client: client, Now: time.Now, warnedGone: make(map[string]string)}
}

func (u *TrivyUpdater) SetLogger(logger interface{ LogWarn(string, string) }) {
	u.Logger = logger
}

func (u *TrivyUpdater) now() time.Time {
	if u.Now != nil {
		return u.Now().UTC()
	}
	return time.Now().UTC()
}

// Update downloads and atomically installs the configured Trivy OCI layer.
// A valid database whose NextUpdate is still in the future is left untouched.
func (u *TrivyUpdater) Update(ctx context.Context) error {
	if strings.TrimSpace(u.DataDir) == "" {
		return errors.New("security data directory is required")
	}
	if u.Client == nil {
		return errors.New("trivy OCI HTTP client is required")
	}
	source, err := parseTrivySource(u.Source)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	gone, err := remoteSourceGone(u.DataDir, "trivy_oci_db")
	if err != nil {
		return err
	}
	finalDir := filepath.Join(u.DataDir, "security", "trivy")
	if metadata, err := readTrivyMetadata(filepath.Join(finalDir, "metadata.json")); err == nil && metadata.NextUpdate.After(u.now()) {
		if !gone {
			if info, statErr := os.Stat(filepath.Join(finalDir, "trivy.db")); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
				return nil
			}
		}
	}
	manifestURL := "https://" + source.Host + "/v2/" + source.Repository + "/manifests/" + url.PathEscape(source.Tag)
	manifestBody, _, err := u.registryGet(ctx, manifestURL, source.Repository, "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	if err != nil {
		return u.recordSourceFailure(fmt.Errorf("fetch Trivy OCI manifest: %w", err), manifestURL)
	}
	var manifest trivyManifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		return fmt.Errorf("decode Trivy OCI manifest: %w", err)
	}
	if manifest.SchemaVersion != 2 {
		return fmt.Errorf("unsupported Trivy OCI manifest schema %d", manifest.SchemaVersion)
	}
	var layer *struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	}
	for i := range manifest.Layers {
		if manifest.Layers[i].MediaType == trivyLayerMediaType {
			layer = &manifest.Layers[i]
			break
		}
	}
	if layer == nil || layer.Digest == "" || layer.Size <= 0 {
		return errors.New("trivy OCI manifest has no valid database layer")
	}
	blobURL := "https://" + source.Host + "/v2/" + source.Repository + "/blobs/" + url.PathEscape(layer.Digest)
	blob, _, err := u.registryGet(ctx, blobURL, source.Repository, "")
	if err != nil {
		return u.recordSourceFailure(fmt.Errorf("fetch Trivy database layer: %w", err), blobURL)
	}
	if int64(len(blob)) != layer.Size {
		return fmt.Errorf("trivy database layer size is %d bytes, manifest declares %d", len(blob), layer.Size)
	}
	if !validOCIDigest(layer.Digest, blob) {
		return errors.New("trivy database layer digest does not match manifest")
	}
	parent := filepath.Dir(finalDir)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return fmt.Errorf("create Trivy data directory: %w", err)
	}
	stage, err := os.MkdirTemp(parent, ".trivy-update-*")
	if err != nil {
		return fmt.Errorf("create Trivy staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := os.Chmod(stage, 0755); err != nil {
		return err
	}
	if err := extractTrivyLayer(blob, stage); err != nil {
		return err
	}
	metadata, err := readTrivyMetadata(filepath.Join(stage, "metadata.json"))
	if err != nil {
		return fmt.Errorf("validate Trivy metadata: %w", err)
	}
	dbInfo, err := os.Stat(filepath.Join(stage, "trivy.db"))
	if err != nil || !dbInfo.Mode().IsRegular() || dbInfo.Size() == 0 {
		return errors.New("trivy layer has no non-empty regular trivy.db")
	}
	if metadata.NextUpdate.IsZero() {
		return errors.New("trivy metadata has no valid NextUpdate")
	}
	if err := os.WriteFile(filepath.Join(stage, ".last_updated"), []byte(u.now().Format(time.RFC3339)+"\n"), 0644); err != nil {
		return fmt.Errorf("write Trivy update marker: %w", err)
	}
	if err := syncDir(stage); err != nil {
		return err
	}
	if err := replaceTrivyDirectory(stage, finalDir, parent); err != nil {
		return err
	}
	return clearRemoteSourceGone(u.DataDir, "trivy_oci_db")
}

func (u *TrivyUpdater) recordSourceFailure(err error, sourceURL string) error {
	status, gone := goneSourceStatus(err)
	if !gone {
		return err
	}
	const sourceID = "trivy_oci_db"
	if markErr := markRemoteSourceGone(u.DataDir, sourceID, status); markErr != nil {
		return errors.Join(err, markErr)
	}
	day := u.now().Format("2006-01-02")
	if u.warnedGone == nil {
		u.warnedGone = make(map[string]string)
	}
	if u.warnedGone[sourceID] != day {
		u.warnedGone[sourceID] = day
		if u.Logger != nil {
			u.Logger.LogWarn("data-source", fmt.Sprintf("Data source %s is gone: HTTP %d for %s", sourceID, status, sourceURL))
		}
	}
	return err
}

func validOCIDigest(value string, content []byte) bool {
	algorithm, encoded, ok := strings.Cut(value, ":")
	if !ok || algorithm != "sha256" {
		return false
	}
	digest := sha256.Sum256(content)
	return encoded == hex.EncodeToString(digest[:])
}

func parseTrivySource(value string) (trivySource, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "://") || strings.ContainsAny(value, "?#@ ") {
		return trivySource{}, errors.New("trivy source must be a registry/repository:tag reference without a scheme")
	}
	slash := strings.IndexByte(value, '/')
	if slash <= 0 || slash == len(value)-1 {
		return trivySource{}, errors.New("trivy source must include registry and repository")
	}
	registryAndRepo := value[:slash]
	repositoryTag := value[slash+1:]
	colon := strings.LastIndexByte(repositoryTag, ':')
	if colon <= 0 || colon == len(repositoryTag)-1 {
		return trivySource{}, errors.New("trivy source must include an explicit tag")
	}
	host, repository, tag := strings.ToLower(registryAndRepo), repositoryTag[:colon], repositoryTag[colon+1:]
	if strings.Contains(host, ":") {
		return trivySource{}, errors.New("trivy source registry must not specify a port")
	}
	if !validTrivyRegistryHost(host) {
		return trivySource{}, errors.New("invalid Trivy registry host")
	}
	if strings.Contains(repository, "..") || path.Clean(repository) != repository || strings.HasPrefix(repository, "/") {
		return trivySource{}, errors.New("invalid Trivy repository path")
	}
	for _, char := range tag {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', strings.ContainsRune("._-", char):
		default:
			return trivySource{}, errors.New("invalid Trivy image tag")
		}
	}
	return trivySource{Host: host, Repository: repository, Tag: tag}, nil
}

func validTrivyRegistryHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			switch {
			case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
			default:
				return false
			}
		}
	}
	return true
}

func (u *TrivyUpdater) registryGet(ctx context.Context, endpoint, repository, accept string) ([]byte, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", err
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := u.Client.Do(request)
	if err != nil {
		return nil, "", err
	}
	if response.StatusCode == http.StatusUnauthorized {
		challenge := response.Header.Get("WWW-Authenticate")
		_ = response.Body.Close()
		token, tokenErr := u.registryBearerToken(ctx, challenge, repository)
		if tokenErr != nil {
			return nil, "", tokenErr
		}
		retry, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, "", reqErr
		}
		if accept != "" {
			retry.Header.Set("Accept", accept)
		}
		retry.Header.Set("Authorization", "Bearer "+token)
		response, err = u.Client.Do(retry)
		if err != nil {
			return nil, "", err
		}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, "", remoteHTTPError{statusCode: response.StatusCode}
	}
	contentType := response.Header.Get("Content-Type")
	limit := int64(16 * 1024 * 1024)
	if strings.Contains(endpoint, "/blobs/") {
		limit = 2 * 1024 * 1024 * 1024
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(body)) > limit {
		return nil, "", fmt.Errorf("registry response exceeds %d bytes", limit)
	}
	return body, contentType, nil
}

func (u *TrivyUpdater) registryBearerToken(ctx context.Context, challenge, repository string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return "", errors.New("registry did not provide a Bearer authentication challenge")
	}
	params, err := parseAuthChallenge(strings.TrimSpace(challenge[len("Bearer "):]))
	if err != nil {
		return "", err
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" || realm.Host == "" {
		return "", errors.New("registry Bearer challenge has an invalid HTTPS realm")
	}
	query := realm.Query()
	if service := params["service"]; service != "" {
		query.Set("service", service)
	}
	query.Set("scope", "repository:"+repository+":pull")
	realm.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	response, err := u.Client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry token endpoint returned HTTP %d", response.StatusCode)
	}
	var tokenResponse struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1024*1024)).Decode(&tokenResponse); err != nil {
		return "", err
	}
	if tokenResponse.Token == "" {
		tokenResponse.Token = tokenResponse.AccessToken
	}
	if tokenResponse.Token == "" {
		return "", errors.New("registry token response is empty")
	}
	return tokenResponse.Token, nil
}

func parseAuthChallenge(value string) (map[string]string, error) {
	result := make(map[string]string)
	for len(value) > 0 {
		value = strings.TrimLeft(value, " ,")
		index := strings.IndexByte(value, '=')
		if index <= 0 {
			return nil, errors.New("malformed registry authentication challenge")
		}
		key := strings.TrimSpace(value[:index])
		value = strings.TrimSpace(value[index+1:])
		var field string
		if strings.HasPrefix(value, "\"") {
			value = value[1:]
			var builder strings.Builder
			closed := false
			for i := 0; i < len(value); i++ {
				if value[i] == '\\' && i+1 < len(value) {
					i++
					builder.WriteByte(value[i])
					continue
				}
				if value[i] == '"' {
					value = value[i+1:]
					closed = true
					break
				}
				builder.WriteByte(value[i])
			}
			if !closed {
				return nil, errors.New("unterminated registry authentication challenge value")
			}
			field = builder.String()
		} else {
			end := strings.IndexByte(value, ',')
			if end < 0 {
				field, value = value, ""
			} else {
				field, value = strings.TrimSpace(value[:end]), value[end:]
			}
		}
		result[key] = field
		value = strings.TrimLeft(value, " ,")
	}
	return result, nil
}

func extractTrivyLayer(blob []byte, destination string) error {
	gz, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return fmt.Errorf("open Trivy gzip layer: %w", err)
	}
	defer func() { _ = gz.Close() }()
	reader := tar.NewReader(gz)
	found := make(map[string]bool)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Trivy tar layer: %w", err)
		}
		clean := path.Clean(header.Name)
		name := path.Base(clean)
		if name != "trivy.db" && name != "metadata.json" {
			continue
		}
		if clean == "." || strings.HasPrefix(clean, "../") || header.Typeflag != tar.TypeReg {
			return fmt.Errorf("invalid Trivy archive entry %q", header.Name)
		}
		if found[name] {
			return fmt.Errorf("duplicate Trivy archive entry %q", name)
		}
		maxSize := int64(512 * 1024)
		if name == "trivy.db" {
			maxSize = 2 * 1024 * 1024 * 1024
		}
		if header.Size <= 0 || header.Size > maxSize {
			return fmt.Errorf("invalid Trivy archive entry size for %q", name)
		}
		file, err := os.OpenFile(filepath.Join(destination, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		written, copyErr := io.CopyN(file, reader, header.Size)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("extract %s: %w", name, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
		if written != header.Size {
			return fmt.Errorf("short Trivy archive entry %s", name)
		}
		found[name] = true
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return fmt.Errorf("validate Trivy gzip layer: %w", err)
	}
	if !found["trivy.db"] || !found["metadata.json"] {
		return errors.New("trivy layer must contain trivy.db and metadata.json")
	}
	return nil
}

func readTrivyMetadata(file string) (trivyMetadata, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return trivyMetadata{}, err
	}
	var metadata trivyMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return trivyMetadata{}, err
	}
	if metadata.NextUpdate.IsZero() {
		return trivyMetadata{}, errors.New("missing NextUpdate")
	}
	return metadata, nil
}

func replaceTrivyDirectory(stage, finalDir, parent string) error {
	backup := filepath.Join(parent, ".trivy-previous-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	hadPrevious := false
	if _, err := os.Stat(finalDir); err == nil {
		if err := os.Rename(finalDir, backup); err != nil {
			return fmt.Errorf("stage previous Trivy data: %w", err)
		}
		hadPrevious = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(stage, finalDir); err != nil {
		if hadPrevious {
			_ = os.Rename(backup, finalDir)
		}
		return fmt.Errorf("install Trivy data: %w", err)
	}
	if err := syncDir(parent); err != nil {
		_ = os.RemoveAll(finalDir)
		if hadPrevious {
			_ = os.Rename(backup, finalDir)
		}
		return err
	}
	if hadPrevious {
		if err := os.RemoveAll(backup); err != nil {
			return fmt.Errorf("remove prior Trivy data: %w", err)
		}
	}
	return nil
}

func syncDir(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
