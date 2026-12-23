package server

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TrivyHealthCheck reports the freshness of the installed Trivy database.
func TrivyHealthCheck(dataDir string, now time.Time) string {
	if gone, err := remoteSourceGone(dataDir, "trivy_oci_db"); err != nil || gone {
		return "error"
	}
	directory := filepath.Join(dataDir, "security", "trivy")
	databaseInfo, err := os.Stat(filepath.Join(directory, "trivy.db"))
	if err != nil || !databaseInfo.Mode().IsRegular() || databaseInfo.Size() == 0 {
		return "error"
	}
	if _, err := readTrivyMetadata(filepath.Join(directory, "metadata.json")); err != nil {
		return "error"
	}
	marker, err := os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil {
		return "error"
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil || updatedAt.After(now.Add(time.Minute)) {
		return "error"
	}
	if now.Sub(updatedAt) > 72*time.Hour {
		return "degraded"
	}
	return "ok"
}
