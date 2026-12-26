package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"testing"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
)

type anomalyRowsDriver struct{}

type anomalyRowsConn struct{}

type anomalyRowsResult struct{}

var registerAnomalyRowsDriver sync.Once

func (anomalyRowsDriver) Open(string) (driver.Conn, error) { return anomalyRowsConn{}, nil }

func (anomalyRowsConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }

func (anomalyRowsConn) Close() error { return nil }

func (anomalyRowsConn) Begin() (driver.Tx, error) { return nil, errors.New("not supported") }

func (anomalyRowsConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return anomalyRowsResult{}, nil
}

func (anomalyRowsResult) Columns() []string { return []string{"value"} }

func (anomalyRowsResult) Close() error { return nil }

func (anomalyRowsResult) Next([]driver.Value) error {
	return &mysql.MySQLError{Number: 1030}
}

func TestDatabaseRowsObservesDeferredDriverError(t *testing.T) {
	registerAnomalyRowsDriver.Do(func() { sql.Register("cassocial-anomaly-rows", anomalyRowsDriver{}) })
	handle, err := sql.Open("cassocial-anomaly-rows", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	db := &DB{writeDB: handle, Driver: "mysql"}
	calls := 0
	db.SetDatabaseAnomalyHandler(func(anomaly DatabaseAnomaly) {
		calls++
		if anomaly.Database != databaseServer || anomaly.Code != "mysql:1030" {
			t.Errorf("anomaly = %#v", anomaly)
		}
	})
	rows, err := db.Query("SELECT value")
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Fatal("Next() succeeded after the driver returned an error")
	}
	if err := rows.Err(); err == nil {
		t.Fatal("Rows.Err() omitted the deferred driver error")
	}
	if calls != 1 {
		t.Fatalf("anomaly handler called %d times, want once", calls)
	}
}

func TestClassifyDatabaseErrorUsesTypedAllowlist(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		err    error
		want   string
	}{
		{name: "postgres internal", driver: "pgx", err: &pgconn.PgError{Code: "XX001"}, want: "postgres:XX"},
		{name: "postgres system", driver: "postgres", err: &pgconn.PgError{Code: "58030"}, want: "postgres:58"},
		{name: "mysql storage engine", driver: "mysql", err: &mysql.MySQLError{Number: 1030}, want: "mysql:1030"},
		{name: "mysql crashed table", driver: "mysql", err: &mysql.MySQLError{Number: 1194}, want: "mysql:1194"},
		{name: "sql server read", driver: "sqlserver", err: mssql.Error{Number: 824}, want: "sqlserver:824"},
		{name: "sql server pointer error", driver: "mssql", err: &mssql.Error{Number: 825}, want: "sqlserver:825"},
		{name: "constraint", driver: "mysql", err: &mysql.MySQLError{Number: 1062}},
		{name: "message is not inspected", driver: "pgx", err: errors.New("XX001 SQLSTATE in arbitrary text")},
		{name: "libsql has no typed code", driver: "libsql", err: &pgconn.PgError{Code: "XX001"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			signal, code, ok := ClassifyDatabaseError(test.driver, test.err)
			if test.want == "" {
				if ok {
					t.Fatalf("classified ordinary error as %s/%s", signal, code)
				}
				return
			}
			if !ok || signal != "driver_error" || code != test.want {
				t.Fatalf("ClassifyDatabaseError() = %q, %q, %t; want driver_error, %q, true", signal, code, ok, test.want)
			}
		})
	}
}

func TestParseExpectedSchemaCapturesColumnsAndAlterations(t *testing.T) {
	definitions := parseExpectedSchema(`CREATE TABLE IF NOT EXISTS dbo.users (
		id INTEGER PRIMARY KEY,
		username TEXT NOT NULL,
		settings TEXT DEFAULT ('{}'),
		CONSTRAINT users_name UNIQUE (username)
	);
	ALTER TABLE dbo.users ADD COLUMN email TEXT;`)
	columns := definitions["users"]
	for _, expected := range []string{"id", "username", "settings", "email"} {
		if _, found := columns[expected]; !found {
			t.Errorf("schema parser omitted column %q: %#v", expected, columns)
		}
	}
	if _, found := columns["constraint"]; found {
		t.Fatalf("schema parser treated a constraint as a column: %#v", columns)
	}
}

func TestDatabaseAnomalyIsReportedOncePerAffectedDatabase(t *testing.T) {
	db := &DB{Driver: "mysql"}
	var calls int
	db.SetDatabaseAnomalyHandler(func(anomaly DatabaseAnomaly) {
		calls++
		if anomaly.Database != databaseUsers || anomaly.Signal != "driver_error" || anomaly.Code != "mysql:1195" {
			t.Errorf("anomaly = %#v", anomaly)
		}
	})
	db.observeDatabaseError(databaseUsers, &mysql.MySQLError{Number: 1195})
	db.observeDatabaseError(databaseUsers, &mysql.MySQLError{Number: 1195})
	if calls != 1 {
		t.Fatalf("anomaly handler called %d times, want once", calls)
	}
	if anomaly, found := db.databaseAnomalies[databaseUsers]; !found || anomaly.Code != "mysql:1195" {
		t.Fatalf("database anomaly state = %#v, found=%t", anomaly, found)
	}
}

func TestDatabaseAnomalyBlocksOnlyWritesToAffectedDatabase(t *testing.T) {
	db := newTestDB(t)
	if err := db.raiseDatabaseAnomaly(databaseUsers, "driver_error", "sqlite:11", nil); err == nil {
		t.Fatal("raiseDatabaseAnomaly returned nil")
	}
	userWriteCalled := false
	if err := db.writeUsers(context.Background(), func(*sql.Tx) error {
		userWriteCalled = true
		return nil
	}); err == nil {
		t.Fatal("user database write succeeded during user database maintenance")
	} else {
		var anomaly DatabaseAnomaly
		if !errors.As(err, &anomaly) || anomaly.Database != databaseUsers {
			t.Fatalf("user database write error = %v, want users database anomaly", err)
		}
	}
	if userWriteCalled {
		t.Fatal("user write callback ran during user database maintenance")
	}
	if _, err := db.BeginUsers(); err == nil {
		t.Fatal("BeginUsers succeeded during user database maintenance")
	}
	serverWriteCalled := false
	if err := db.Write(context.Background(), func(*sql.Tx) error {
		serverWriteCalled = true
		return nil
	}); err != nil {
		t.Fatalf("unaffected server database write failed: %v", err)
	}
	if !serverWriteCalled {
		t.Fatal("unaffected server write callback did not run")
	}
}

func TestDatabaseAnomalyBlocksExecBeforeItChangesTheDatabase(t *testing.T) {
	db := newTestDB(t)
	if err := db.raiseDatabaseAnomaly(databaseServer, "driver_error", "sqlite:11", nil); err == nil {
		t.Fatal("raiseDatabaseAnomaly returned nil")
	}
	if _, err := db.Exec(`CREATE TABLE anomaly_write_guard (id INTEGER PRIMARY KEY)`); err == nil {
		t.Fatal("Exec succeeded during server database maintenance")
	} else {
		var anomaly DatabaseAnomaly
		if !errors.As(err, &anomaly) || anomaly.Database != databaseServer {
			t.Fatalf("Exec error = %v, want server database anomaly", err)
		}
	}
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'anomaly_write_guard'`)
	if err != nil {
		t.Fatalf("query schema after blocked Exec: %v", err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		t.Fatal("blocked Exec created the table")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseAnomalyBlocksWriteQueriesThatReturnRows(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`CREATE TABLE anomaly_returning_write (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if err := db.raiseDatabaseAnomaly(databaseServer, "driver_error", "sqlite:11", nil); err == nil {
		t.Fatal("raiseDatabaseAnomaly returned nil")
	}
	query := `INSERT INTO anomaly_returning_write (id) VALUES (1) RETURNING id`
	if _, err := db.Query(query); err == nil {
		t.Fatal("Query executed a write during server database maintenance")
	} else {
		var anomaly DatabaseAnomaly
		if !errors.As(err, &anomaly) || anomaly.Database != databaseServer {
			t.Fatalf("Query error = %v, want server database anomaly", err)
		}
	}
	var insertedID int64
	if err := db.QueryRow(query).Scan(&insertedID); err == nil {
		t.Fatal("QueryRow executed a write during server database maintenance")
	} else {
		var anomaly DatabaseAnomaly
		if !errors.As(err, &anomaly) || anomaly.Database != databaseServer {
			t.Fatalf("QueryRow error = %v, want server database anomaly", err)
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM anomaly_returning_write`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("write-returning query changed the table: count=%d err=%v", count, err)
	}
}

func TestSQLQueryMayWriteIgnoresCommentsAndStringValues(t *testing.T) {
	for _, test := range []struct {
		query string
		want  bool
	}{
		{query: `SELECT 'UPDATE x'`, want: false},
		{query: `/* INSERT INTO x */ SELECT 1 -- DELETE FROM y`, want: false},
		{query: `SELECT 1; INSERT INTO x VALUES (1)`, want: true},
		{query: `WITH changed AS (DELETE FROM x RETURNING id) SELECT id FROM changed`, want: true},
		{query: `-- safe read
UPDATE x SET value = 1 RETURNING id`, want: true},
	} {
		if got := sqlQueryMayWrite(test.query); got != test.want {
			t.Errorf("sqlQueryMayWrite(%q) = %t, want %t", test.query, got, test.want)
		}
	}
}

func TestValidateSchemaFindsMissingExpectedColumn(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`CREATE TABLE schema_check_case (id INTEGER PRIMARY KEY, present TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.schemaMu.Lock()
	db.expectedSchema[databaseServer] = map[string]map[string]struct{}{
		"schema_check_case": {"id": {}, "present": {}, "missing": {}},
	}
	db.schemaMu.Unlock()
	if err := db.ValidateSchema(); err == nil {
		t.Fatal("ValidateSchema succeeded with a missing expected column")
	} else {
		var anomaly DatabaseAnomaly
		if !errors.As(err, &anomaly) || anomaly.Signal != "schema_check" || !strings.HasPrefix(anomaly.Code, "column_missing:") {
			t.Fatalf("ValidateSchema error = %v, want structured missing-column anomaly", err)
		}
	}
}

func TestEnsureSchemaTracksTablesCreatedBySpecializedMigrations(t *testing.T) {
	db := newTestDB(t)
	db.schemaMu.RLock()
	tables := db.expectedSchema[databaseUsers]
	_, inviteTracked := tables["invites"]
	_, requestsTracked := tables["privacy_requests"]
	_, domainsTracked := tables["custom_domains"]
	db.schemaMu.RUnlock()
	if !inviteTracked || !requestsTracked || !domainsTracked {
		t.Fatalf("user schema tracker missed specialized tables: invite=%t requests=%t domains=%t", inviteTracked, requestsTracked, domainsTracked)
	}
	if err := db.CheckDatabaseHealth(); err != nil {
		t.Fatalf("CheckDatabaseHealth on freshly initialized databases: %v", err)
	}
}

func TestCheckDatabaseHealthFindsForeignKeyViolation(t *testing.T) {
	db := newTestDB(t)
	conn, err := db.writeDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"PRAGMA foreign_keys = OFF",
		"CREATE TABLE anomaly_parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE anomaly_child (parent_id INTEGER REFERENCES anomaly_parent(id))",
		"INSERT INTO anomaly_child (parent_id) VALUES (99)",
		"PRAGMA foreign_keys = ON",
	} {
		if _, err := conn.ExecContext(context.Background(), statement); err != nil {
			t.Fatalf("execute integrity fixture statement %q: %v", statement, err)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close integrity fixture connection: %v", err)
	}
	if err := db.CheckDatabaseHealth(); err == nil {
		t.Fatal("CheckDatabaseHealth succeeded with a foreign-key violation")
	} else {
		var anomaly DatabaseAnomaly
		if !errors.As(err, &anomaly) || anomaly.Database != databaseServer || anomaly.Signal != "foreign_key_check" {
			t.Fatalf("CheckDatabaseHealth error = %v, want server foreign_key_check anomaly", err)
		}
	}
}
