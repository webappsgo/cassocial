package store

import (
	"strings"
	"testing"
)

func TestConnectLibSQLRejectsQueryParametersWithoutLeakingValues(t *testing.T) {
	const url = "libsql://db.example.test?authToken=private-value"
	_, err := ConnectWithDBDir("libsql", url, "", "private-value")
	if err == nil {
		t.Fatal("ConnectWithDBDir() accepted a URL with query parameters")
	}
	if strings.Contains(err.Error(), "private-value") {
		t.Fatalf("connection error leaked a token: %v", err)
	}
	if !strings.Contains(err.Error(), "server.database.url") {
		t.Fatalf("connection error does not identify the database URL key: %v", err)
	}
}

func TestConnectLibSQLRejectsUnsupportedScheme(t *testing.T) {
	_, err := ConnectWithDBDir("libsql", "postgres://db.example.test", "")
	if err == nil || !strings.Contains(err.Error(), "server.database.url") {
		t.Fatalf("ConnectWithDBDir() error = %v, want sanitized database URL error", err)
	}
}

func TestConnectLibSQLRejectsPublicHTTPHostWithoutLeakingToken(t *testing.T) {
	_, err := ConnectWithDBDir("libsql", "http://8.8.8.8:8080", "", "private-token")
	if err == nil || !strings.Contains(err.Error(), "loopback or private") {
		t.Fatalf("ConnectWithDBDir() error = %v, want private host rejection", err)
	}
	if strings.Contains(err.Error(), "private-token") {
		t.Fatalf("connection error leaked a token: %v", err)
	}
}

func TestLibSQLUsesRemoteSQLiteTableNames(t *testing.T) {
	db := &DB{Driver: "libsql"}
	if got := db.tableName("users"); got != "usr_users" {
		t.Fatalf("tableName(users) = %q, want usr_users", got)
	}
	if got := db.tableName("audit_log"); got != "srv_audit_log" {
		t.Fatalf("tableName(audit_log) = %q, want srv_audit_log", got)
	}
	if got := db.Rebind("SELECT * FROM users WHERE id = ?"); got != "SELECT * FROM usr_users WHERE id = ?" {
		t.Fatalf("Rebind() = %q, want SQLite placeholders and remote prefix", got)
	}
}
