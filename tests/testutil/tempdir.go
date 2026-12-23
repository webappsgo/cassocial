package testutil

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func ProjectRunDir(t testing.TB) string {
	t.Helper()
	projectTemp := strings.TrimSpace(os.Getenv("PROJECT_TMP_DIR"))
	if projectTemp == "" {
		projectTemp = inferredProjectTempDir(t)
	}
	projectTemp, err := filepath.Abs(projectTemp)
	if err != nil {
		t.Fatalf("resolve project temp directory: %v", err)
	}
	runsDir := filepath.Join(projectTemp, "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		t.Fatalf("create project run directory: %v", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(projectTemp)
	if err != nil {
		t.Fatalf("resolve project temp directory symlinks: %v", err)
	}
	internalName := strings.TrimSpace(os.Getenv("INTERNAL_NAME"))
	if internalName == "" {
		internalName = filepath.Base(filepath.Clean(projectTemp))
	}
	if internalName == "." || internalName == string(filepath.Separator) || filepath.Base(internalName) != internalName {
		t.Fatalf("invalid project internal name %q", internalName)
	}
	runDir, err := os.MkdirTemp(runsDir, internalName+"-")
	if err != nil {
		t.Fatalf("create project-scoped test directory: %v", err)
	}
	resolvedRun, err := filepath.EvalSymlinks(runDir)
	if err != nil {
		_ = os.RemoveAll(runDir)
		t.Fatalf("resolve project-scoped test directory: %v", err)
	}
	relativeRun, err := filepath.Rel(resolvedRoot, resolvedRun)
	if err != nil || relativeRun == ".." || strings.HasPrefix(relativeRun, ".."+string(filepath.Separator)) {
		_ = os.RemoveAll(runDir)
		t.Fatalf("project-scoped test directory %q resolves outside %q", resolvedRun, resolvedRoot)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(runDir); err != nil {
			t.Errorf("remove project-scoped test directory: %v", err)
		}
	})
	return runDir
}

func inferredProjectTempDir(t testing.TB) string {
	t.Helper()
	buildInfo, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("PROJECT_TMP_DIR is unset and Go module identity is unavailable")
	}
	segments := strings.Split(strings.Trim(buildInfo.Main.Path, "/"), "/")
	if len(segments) < 2 || segments[len(segments)-2] == "" || segments[len(segments)-1] == "" {
		t.Fatalf("PROJECT_TMP_DIR is unset and module path %q has no org/project identity", buildInfo.Main.Path)
	}
	tempRoot := strings.TrimSpace(os.Getenv("TMPDIR"))
	if tempRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("PROJECT_TMP_DIR is unset and the user home is unavailable: %v", err)
		}
		tempRoot = filepath.Join(home, ".local", "tmp")
	}
	return filepath.Join(tempRoot, segments[len(segments)-2], segments[len(segments)-1])
}
