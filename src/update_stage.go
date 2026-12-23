package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/src/server"
)

var stagedUpdateVersionPattern = regexp.MustCompile(`^(v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)|[0-9]{14}-beta|devel)$`)

func safeStagedName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\\:\x00")
}

func readStagedUpdateVersion(dataDir string) string {
	stageDir, err := openUpdateStageDirectory(dataDir)
	if err != nil || stageDir == nil {
		return "unknown"
	}
	defer func() { _ = stageDir.Close() }()
	data, err := readStagedFileAt(stageDir, appPaths.InternalName()+".version")
	if err != nil {
		return "unknown"
	}
	version := strings.TrimSpace(string(data))
	if !stagedUpdateVersionPattern.MatchString(version) {
		return "unknown"
	}
	return version
}

func applyStagedUpdate(cfg *config.Config, binaryPath string) (bool, error) {
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" {
		return false, errors.New("staged update requires loaded configuration")
	}
	stageDir, err := openUpdateStageDirectory(cfg.DataDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, errors.New("staged update directory is not a real directory")
	}
	if stageDir == nil {
		return false, nil
	}
	defer func() { _ = stageDir.Close() }()
	stageName := appPaths.InternalName() + ".new"
	info, err := stagedFileInfoAt(stageDir, stageName)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect staged update: %w", err)
	}
	if !info.Mode().IsRegular() {
		cleanupStagedUpdateAt(stageDir)
		return true, errors.New("staged update is not a regular file")
	}
	cleanup := true
	defer func() {
		if cleanup {
			cleanupStagedUpdateAt(stageDir)
		}
	}()
	versionData, err := readStagedFileAt(stageDir, appPaths.InternalName()+".version")
	if err != nil {
		return true, fmt.Errorf("read staged update version: %w", err)
	}
	version := strings.TrimSpace(string(versionData))
	if version == "" {
		return true, errors.New("staged update version is empty")
	}
	if _, err := os.Lstat(updatePendingPath(binaryPath)); err == nil {
		cleanup = false
		return true, errors.New("a prior server update is pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("inspect pending update: %w", err)
	}

	releases, err := fetchReleaseList()
	if err != nil {
		return true, fmt.Errorf("fetch staged release metadata: %w", err)
	}
	records := make([]server.ReleaseRecord, 0, len(releases))
	var release *githubReleaseListItem
	for index := range releases {
		item := &releases[index]
		records = append(records, server.ReleaseRecord{TagName: item.TagName, Draft: item.Draft, Prerelease: item.Prerelease, PublishedAt: item.PublishedAt})
		if item.TagName == version {
			release = item
		}
	}
	if release == nil {
		return true, errors.New("staged version is no longer present in official release metadata")
	}
	candidate := server.ReleaseRecord{TagName: release.TagName, Draft: release.Draft, Prerelease: release.Prerelease, PublishedAt: release.PublishedAt}
	if !server.ReleaseIsNewer(candidate, Version, records, server.BuildEpoch()) {
		return true, errors.New("staged version is not newer than the running server")
	}
	assetName := fmt.Sprintf("%s-%s-%s", appPaths.InternalName(), runtime.GOOS, runtime.GOARCH)
	var checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
			break
		}
	}
	if checksumURL == "" {
		return true, errors.New("official release is missing its checksum asset")
	}
	checksum, err := fetchReleaseChecksum(checksumURL, assetName)
	if err != nil {
		return true, fmt.Errorf("fetch official staged-update checksum: %w", err)
	}
	staged, err := openStagedUpdateAt(stageDir, stageName)
	if err != nil {
		return true, fmt.Errorf("open staged update securely: %w", err)
	}
	protected, err := os.CreateTemp(filepath.Dir(binaryPath), ".cassocial-update-verified-*")
	if err != nil {
		_ = staged.Close()
		return true, fmt.Errorf("create protected update copy: %w", err)
	}
	protectedPath := protected.Name()
	defer func() { _ = os.Remove(protectedPath) }()
	if err := protected.Chmod(0600); err != nil {
		_ = staged.Close()
		_ = protected.Close()
		return true, fmt.Errorf("protect verified update copy: %w", err)
	}
	_, copyErr := io.Copy(protected, staged)
	stageCloseErr := staged.Close()
	syncErr := protected.Sync()
	closeErr := protected.Close()
	if err := errors.Join(copyErr, stageCloseErr, syncErr, closeErr); err != nil {
		return true, fmt.Errorf("copy staged update into protected install directory: %w", err)
	}
	if err := verifyFileSHA256(protectedPath, checksum); err != nil {
		return true, fmt.Errorf("verify protected staged update: %w", err)
	}
	if err := removeUpdateMarkerFile(updateMarkerPath(cfg.DataDir, version, ".ready")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("clear stale readiness marker: %w", err)
	}
	if err := writeUpdatePending(binaryPath, updatePendingRecord{PreviousVersion: Version, AttemptedVersion: version}); err != nil {
		return true, err
	}
	if err := replaceBinary(binaryPath, protectedPath); err != nil {
		_, previousErr := os.Lstat(binaryPath + ".previous")
		_, currentErr := os.Lstat(binaryPath)
		if previousErr == nil && currentErr != nil {
			return true, errors.Join(errUpdateRecoveryRequired, fmt.Errorf("replace server binary: %w", err))
		}
		_ = os.Remove(updatePendingPath(binaryPath))
		return true, fmt.Errorf("replace server binary: %w", err)
	}
	var artifactErrors []error
	for _, name := range []string{
		stageName,
		appPaths.InternalName() + ".sha256",
		appPaths.InternalName() + ".version",
	} {
		if err := unlinkStagedFileAt(stageDir, name); err != nil && !errors.Is(err, os.ErrNotExist) {
			artifactErrors = append(artifactErrors, err)
		}
	}
	if err := errors.Join(artifactErrors...); err != nil {
		rollbackErr := restorePreviousBinary(binaryPath)
		if rollbackErr != nil {
			return true, errors.Join(errUpdateRecoveryRequired, fmt.Errorf("remove staged update artifacts: %w", err), rollbackErr)
		}
		rollbackErr = removeUpdateState(binaryPath, cfg.DataDir, version)
		return true, errors.Join(fmt.Errorf("remove staged update artifacts: %w", err), rollbackErr)
	}
	cleanup = false
	if err := reexecUpdateCandidate(binaryPath, version); err != nil {
		rollbackErr := restorePreviousBinary(binaryPath)
		if rollbackErr != nil {
			return true, errors.Join(errUpdateRecoveryRequired, fmt.Errorf("start updated server candidate: %w", err), rollbackErr)
		}
		_ = removeUpdateState(binaryPath, cfg.DataDir, version)
		return true, errors.Join(fmt.Errorf("start updated server candidate: %w", err), rollbackErr)
	}
	return true, nil
}

func stageManualUpdate(cfg *config.Config, sourcePath, version, checksum string) error {
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" {
		return errors.New("manual update staging requires loaded configuration")
	}
	directory, err := openUpdateStageDirectoryForWrite(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("open manual update staging directory securely: %w", err)
	}
	defer func() { _ = directory.Close() }()
	newName := appPaths.InternalName() + ".new"
	versionName := appPaths.InternalName() + ".version"
	checksumName := appPaths.InternalName() + ".sha256"
	file, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("open verified download for staging: %w", err)
	}
	temp, tempName, err := createStagedTempAt(directory, ".manual-stage-", 0750)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("create manual staged update: %w", err)
	}
	temps := []struct {
		name string
		file *os.File
		dest string
	}{{name: tempName, file: temp, dest: newName}}
	installed := make([]string, 0, 3)
	defer func() {
		for _, item := range temps {
			if item.file != nil {
				_ = item.file.Close()
			}
			_ = unlinkStagedFileAt(directory, item.name)
		}
		for _, name := range installed {
			_ = unlinkStagedFileAt(directory, name)
		}
	}()
	_, copyErr := io.Copy(temp, file)
	sourceCloseErr := file.Close()
	if err := errors.Join(copyErr, sourceCloseErr); err != nil {
		return fmt.Errorf("copy verified update into staging: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync staged update binary: %w", err)
	}
	for _, item := range []struct{ name, dest, content string }{
		{dest: versionName, content: version + "\n"},
		{dest: checksumName, content: checksum + "\n"},
	} {
		metadata, metadataName, err := createStagedTempAt(directory, ".manual-metadata-", 0600)
		if err != nil {
			return fmt.Errorf("create update metadata: %w", err)
		}
		temps = append(temps, struct {
			name string
			file *os.File
			dest string
		}{name: metadataName, file: metadata, dest: item.dest})
		if _, writeErr := io.WriteString(metadata, item.content); writeErr != nil {
			return fmt.Errorf("write update metadata: %w", writeErr)
		}
		if err := metadata.Sync(); err != nil {
			return fmt.Errorf("sync update metadata: %w", err)
		}
	}
	if !isGoTestProcess() {
		if err := setManualStagedUpdateOwnerAt(directory, tempFiles(temps)...); err != nil {
			return fmt.Errorf("set staged update ownership: %w", err)
		}
	}
	for _, item := range temps {
		if err := item.file.Close(); err != nil {
			return fmt.Errorf("close staged update file: %w", err)
		}
		item.file = nil
	}
	for _, item := range temps[1:] {
		if err := renameStagedFileAt(directory, item.name, item.dest); err != nil {
			return fmt.Errorf("install update metadata: %w", err)
		}
		installed = append(installed, item.dest)
	}
	if err := renameStagedFileAt(directory, temps[0].name, temps[0].dest); err != nil {
		return fmt.Errorf("install staged update: %w", err)
	}
	installed = append(installed, temps[0].dest)
	if err := unlinkStagedFileAt(directory, appPaths.InternalName()+".failed-version"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear failed update suppression marker: %w", err)
	}
	installed = nil
	return nil
}

func tempFiles(temps []struct {
	name string
	file *os.File
	dest string
}) []*os.File {
	files := make([]*os.File, 0, len(temps))
	for _, item := range temps {
		files = append(files, item.file)
	}
	return files
}

func suppressFailedStagedVersion(dataDir, version string) error {
	if version == "" || version == "unknown" || filepath.Base(version) != version || strings.ContainsAny(version, `/\\`) {
		return errors.New("failed update version is invalid")
	}
	directory, err := openUpdateStageDirectory(dataDir)
	if err != nil {
		return fmt.Errorf("open failed update directory securely: %w", err)
	}
	defer func() { _ = directory.Close() }()
	return writeFailedStagedVersionAt(directory, version)
}
