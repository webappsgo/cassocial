package store

import (
	"testing"
)

func TestAccountKeyTypeFromSQL(t *testing.T) {
	tests := []struct {
		name        string
		declared    string
		want        AccountKeyType
		wantFailure bool
	}{
		{name: "sqlite integer", declared: "INTEGER", want: AccountKeyInteger},
		{name: "postgres integer", declared: "integer", want: AccountKeyInteger},
		{name: "mysql bigint", declared: "bigint", want: AccountKeyInteger},
		{name: "mssql int", declared: "int", want: AccountKeyInteger},
		{name: "legacy text", declared: "TEXT", want: AccountKeyText},
		{name: "sqlite bounded legacy text", declared: "VARCHAR(255)", want: AccountKeyText},
		{name: "postgres text", declared: "text", want: AccountKeyText},
		{name: "mysql varchar", declared: "varchar", want: AccountKeyText},
		{name: "mssql nvarchar", declared: "nvarchar", want: AccountKeyText},
		{name: "unknown", declared: "blob", wantFailure: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := accountKeyTypeFromSQL(tt.declared)
			if tt.wantFailure {
				if err == nil {
					t.Fatalf("accountKeyTypeFromSQL(%q) error = nil, want error", tt.declared)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("accountKeyTypeFromSQL(%q) = %q, %v; want %q", tt.declared, got, err, tt.want)
			}
		})
	}
}

func TestSQLServerMetadataNameUsesDboAndUnqualifiedTable(t *testing.T) {
	for _, test := range []struct {
		input, schema, table string
	}{
		{input: "dbo.usr_users", schema: "dbo", table: "usr_users"},
		{input: "usr_users", schema: "dbo", table: "usr_users"},
	} {
		schema, table := sqlServerMetadataName(test.input)
		if schema != test.schema || table != test.table {
			t.Errorf("sqlServerMetadataName(%q) = (%q, %q), want (%q, %q)", test.input, schema, table, test.schema, test.table)
		}
	}
}

func TestSQLServerInsertOutputIDPrecedesValues(t *testing.T) {
	got := sqlServerInsertOutputID("INSERT INTO dbo.usr_users (username) VALUES (?)")
	want := "INSERT INTO dbo.usr_users (username) OUTPUT INSERTED.id VALUES (?)"
	if got != want {
		t.Fatalf("SQL Server insert with output = %q, want %q", got, want)
	}
	multiline := "INSERT INTO dbo.usr_users (username, email)\nVALUES (?, ?)"
	wantMultiline := "INSERT INTO dbo.usr_users (username, email)\nOUTPUT INSERTED.id VALUES (?, ?)"
	if got := sqlServerInsertOutputID(multiline); got != wantMultiline {
		t.Fatalf("multiline SQL Server insert with output = %q, want %q", got, wantMultiline)
	}
}

func TestAccountKeyTypeUsesSQLiteUserDatabaseAndPreservesTextIDs(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.userWrite.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.userWrite.Exec(`CREATE TABLE admins (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}

	userKeyType, err := db.AccountKeyType("user")
	if err != nil || userKeyType != AccountKeyInteger {
		t.Fatalf("user account key type = %q, %v; want integer", userKeyType, err)
	}
	adminKeyType, err := db.AccountKeyType("admin")
	if err != nil || adminKeyType != AccountKeyText {
		t.Fatalf("admin account key type = %q, %v; want text", adminKeyType, err)
	}

	userArg, err := db.AccountIDArg("user", "42")
	if err != nil || userArg != int64(42) {
		t.Fatalf("integer user binding = %#v, %v; want int64(42)", userArg, err)
	}
	adminArg, err := db.AccountIDArg("admin", "0042")
	if err != nil || adminArg != "0042" {
		t.Fatalf("text admin binding = %#v, %v; want unchanged text", adminArg, err)
	}
	if _, err := db.AccountIDArg("user", "not-an-integer"); err == nil {
		t.Fatal("integer account key accepted non-integer input")
	}
}

func TestAccountKeyHelpersRejectUnknownAccountKind(t *testing.T) {
	if _, err := accountTable("service"); err == nil {
		t.Fatal("accountTable accepted unsupported account kind")
	}
	if _, err := accountKeyTypeFromSQL(" "); err == nil {
		t.Fatal("accountKeyTypeFromSQL accepted an empty declaration")
	}
}
