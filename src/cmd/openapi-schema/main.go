package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/handler"
	"github.com/webappsgo/cassocial/src/server/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "openapi-schema:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: openapi-schema OUTPUT_FILE")
	}
	projectTemp := strings.TrimSpace(os.Getenv("PROJECT_TMP_DIR"))
	if projectTemp == "" {
		return errors.New("PROJECT_TMP_DIR is required")
	}
	projectTemp, err := filepath.Abs(projectTemp)
	if err != nil {
		return fmt.Errorf("resolve project temp directory: %w", err)
	}
	internalName := filepath.Base(filepath.Clean(projectTemp))
	if internalName == "." || internalName == string(filepath.Separator) || internalName == "" {
		return errors.New("PROJECT_TMP_DIR must end with the project internal name")
	}
	runsDir := filepath.Join(projectTemp, "runs")
	if err := os.MkdirAll(runsDir, 0755); err != nil {
		return fmt.Errorf("create project run directory: %w", err)
	}
	outputPath, err := filepath.Abs(args[0])
	if err != nil {
		return fmt.Errorf("resolve output path: %w", err)
	}
	relativeOutput, err := filepath.Rel(runsDir, outputPath)
	if err != nil || relativeOutput == ".." || strings.HasPrefix(relativeOutput, ".."+string(filepath.Separator)) {
		return errors.New("output file must be under PROJECT_TMP_DIR/runs")
	}
	runDir, err := os.MkdirTemp(runsDir, internalName+"-")
	if err != nil {
		return fmt.Errorf("create temporary router data directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(runDir) }()
	configDir := filepath.Join(runDir, "config")
	dataDir := filepath.Join(runDir, "data")
	logDir := filepath.Join(runDir, "logs")
	for _, directory := range []string{configDir, dataDir, logDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create temporary router directory: %w", err)
		}
	}
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		return fmt.Errorf("open in-memory schema database: %w", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("initialize schema database: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate ephemeral schema key: %w", err)
	}
	cfg := &config.Config{
		ConfigDir: configDir,
		DataDir:   dataDir,
		LogDir:    logDir,
		Server: config.ServerConfig{
			APIVersion: "v1",
			AdminPath:  "administration",
			Security:   config.SecurityConfig{EncryptionKey: key, EncryptionKeyVersion: 1},
			I18N:       config.I18NConfig{DefaultLanguage: "en"},
		},
	}
	router := handler.NewRouter(db, server.NewAuth(db, string(key)), cfg, "en")
	defer func() { _ = router.Close() }()
	if router == nil {
		return errors.New("router initialization returned nil")
	}
	if router.SetupRoutes() == nil {
		return errors.New("router setup returned nil")
	}
	spec := router.OpenAPISpecForGeneration()
	encoded, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("serialize OpenAPI specification: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("create generated OpenAPI directory: %w", err)
	}
	if err := os.WriteFile(outputPath, encoded, 0644); err != nil {
		return fmt.Errorf("write generated OpenAPI specification: %w", err)
	}
	return nil
}
