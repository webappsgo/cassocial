package service

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func connectLegacyTextUserDB(t testing.TB) *store.DB {
	t.Helper()
	dir := t.TempDir()
	users, err := sql.Open("sqlite", filepath.Join(dir, "users.db"))
	if err != nil {
		t.Fatalf("open legacy users database: %v", err)
	}
	if _, err := users.Exec(`CREATE TABLE users (
		id TEXT PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		email TEXT UNIQUE NOT NULL,
		password_hash TEXT,
		role TEXT NOT NULL DEFAULT 'user',
		status TEXT NOT NULL DEFAULT 'active',
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		_ = users.Close()
		t.Fatalf("create legacy text-key users table: %v", err)
	}
	if err := users.Close(); err != nil {
		t.Fatalf("close legacy users database: %v", err)
	}
	db, err := store.ConnectWithDBDir("sqlite", filepath.Join(dir, "server.db"), "", "", filepath.Join(dir, "backup"))
	if err != nil {
		t.Fatalf("connect legacy text-key database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
