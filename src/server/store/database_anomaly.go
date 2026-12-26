package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
	sqlite "modernc.org/sqlite"
)

const (
	databaseServer = "server"
	databaseUsers  = "users"
)

// DatabaseAnomaly contains only fixed database names and structured signals.
// Cause is retained for internal error handling but is never formatted here.
type DatabaseAnomaly struct {
	Database   string
	Signal     string
	Code       string
	DetectedAt time.Time
	Cause      error
}

// Error returns a stable message without driver text or request values.
func (anomaly DatabaseAnomaly) Error() string {
	return fmt.Sprintf("database anomaly: database=%s signal=%s code=%s", anomaly.Database, anomaly.Signal, anomaly.Code)
}

// Unwrap preserves typed driver checks for callers that need them.
func (anomaly DatabaseAnomaly) Unwrap() error { return anomaly.Cause }

// DatabaseRow observes typed engine errors returned while scanning a single row.
type DatabaseRow struct {
	row      *sql.Row
	db       *DB
	database string
	err      error
}

// DatabaseRows observes typed engine errors returned during result iteration.
type DatabaseRows struct {
	rows     *sql.Rows
	db       *DB
	database string
	cancel   context.CancelFunc
}

func (rows *DatabaseRows) Next() bool {
	if rows.rows.Next() {
		return true
	}
	rows.db.observeDatabaseError(rows.database, rows.rows.Err())
	if rows.cancel != nil {
		rows.cancel()
	}
	return false
}

func (rows *DatabaseRows) Scan(dest ...any) error {
	err := rows.rows.Scan(dest...)
	rows.db.observeDatabaseError(rows.database, err)
	return err
}

func (rows *DatabaseRows) Err() error {
	err := rows.rows.Err()
	rows.db.observeDatabaseError(rows.database, err)
	return err
}

func (rows *DatabaseRows) Close() error {
	err := rows.rows.Close()
	rows.db.observeDatabaseError(rows.database, err)
	if rows.cancel != nil {
		rows.cancel()
	}
	return err
}

func (rows *DatabaseRows) Columns() ([]string, error) { return rows.rows.Columns() }

func (rows *DatabaseRows) ColumnTypes() ([]*sql.ColumnType, error) { return rows.rows.ColumnTypes() }

func (rows *DatabaseRows) NextResultSet() bool {
	if rows.rows.NextResultSet() {
		return true
	}
	rows.db.observeDatabaseError(rows.database, rows.rows.Err())
	return false
}

// Scan copies the row into destinations and records only allow-listed engine errors.
func (row *DatabaseRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	err := row.row.Scan(dest...)
	row.db.observeDatabaseError(row.database, err)
	return err
}

// Err reports a deferred row query error and applies the database classifier.
func (row *DatabaseRow) Err() error {
	if row.err != nil {
		return row.err
	}
	err := row.row.Err()
	row.db.observeDatabaseError(row.database, err)
	return err
}

func sqlQueryMayWrite(query string) bool {
	for index := 0; index < len(query); {
		if query[index] == '-' && index+1 < len(query) && query[index+1] == '-' {
			index += 2
			for index < len(query) && query[index] != '\n' {
				index++
			}
			continue
		}
		if query[index] == '/' && index+1 < len(query) && query[index+1] == '*' {
			index += 2
			for index+1 < len(query) && (query[index] != '*' || query[index+1] != '/') {
				index++
			}
			if index+1 < len(query) {
				index += 2
			}
			continue
		}
		if query[index] == '\'' || query[index] == '"' || query[index] == '`' || query[index] == '[' {
			closing := query[index]
			if closing == '[' {
				closing = ']'
			}
			index++
			for index < len(query) {
				if query[index] == closing {
					if closing != ']' && index+1 < len(query) && query[index+1] == closing {
						index += 2
						continue
					}
					index++
					break
				}
				index++
			}
			continue
		}
		if !isSQLWordStart(query[index]) {
			index++
			continue
		}
		start := index
		for index < len(query) && isSQLWordPart(query[index]) {
			index++
		}
		switch strings.ToUpper(query[start:index]) {
		case "INSERT", "UPDATE", "DELETE", "REPLACE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "CALL", "EXEC", "EXECUTE":
			return true
		}
	}
	return false
}

func isSQLWordStart(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value == '_'
}

func isSQLWordPart(value byte) bool {
	return isSQLWordStart(value) || value >= '0' && value <= '9' || value == '$'
}

// SetDatabaseAnomalyHandler registers the runtime maintenance and alert callback.
func (db *DB) SetDatabaseAnomalyHandler(handler func(DatabaseAnomaly)) {
	db.databaseAnomalyMu.Lock()
	db.databaseAnomalyHook = handler
	db.databaseAnomalyMu.Unlock()
}

// ClassifyDatabaseError matches only the driver's typed error and the AI.md allowlist.
func ClassifyDatabaseError(driver string, err error) (signal, code string, ok bool) {
	if err == nil {
		return "", "", false
	}
	switch driver {
	case "sqlite":
		var driverErr *sqlite.Error
		if errors.As(err, &driverErr) {
			primary := driverErr.Code() & 0xff
			if primary == 10 || primary == 11 || primary == 26 {
				return "driver_error", fmt.Sprintf("sqlite:%d", primary), true
			}
		}
	case "pgx", "postgres":
		var driverErr *pgconn.PgError
		if errors.As(err, &driverErr) && (strings.HasPrefix(driverErr.Code, "XX") || strings.HasPrefix(driverErr.Code, "58")) {
			return "driver_error", "postgres:" + driverErr.Code[:2], true
		}
	case "mysql":
		var driverErr *mysql.MySQLError
		if errors.As(err, &driverErr) && (driverErr.Number == 1030 || driverErr.Number == 1194 || driverErr.Number == 1195) {
			return "driver_error", fmt.Sprintf("mysql:%d", driverErr.Number), true
		}
	case "sqlserver", "mssql":
		var value mssql.Error
		if errors.As(err, &value) && (value.Number == 823 || value.Number == 824 || value.Number == 825) {
			return "driver_error", fmt.Sprintf("sqlserver:%d", value.Number), true
		}
		var pointer *mssql.Error
		if errors.As(err, &pointer) && pointer != nil && (pointer.Number == 823 || pointer.Number == 824 || pointer.Number == 825) {
			return "driver_error", fmt.Sprintf("sqlserver:%d", pointer.Number), true
		}
	}
	return "", "", false
}

func databaseForHandle(db *DB, handle *sql.DB) string {
	if db != nil && (db.userWrite != nil && handle == db.userWrite || db.usersRead != nil && handle == db.usersRead) {
		return databaseUsers
	}
	return databaseServer
}

func (db *DB) observeDatabaseError(database string, err error) {
	signal, code, ok := ClassifyDatabaseError(db.Driver, err)
	if ok {
		_ = db.raiseDatabaseAnomaly(database, signal, code, err)
	}
}

func (db *DB) ensureDatabaseWritable(database string) error {
	if db == nil {
		return errors.New("database handle unavailable")
	}
	db.databaseAnomalyMu.Lock()
	anomaly, found := db.databaseAnomalies[database]
	db.databaseAnomalyMu.Unlock()
	if found {
		return anomaly
	}
	return nil
}

func (db *DB) raiseDatabaseAnomaly(database, signal, code string, cause error) error {
	anomaly := DatabaseAnomaly{Database: database, Signal: signal, Code: code, DetectedAt: time.Now().UTC(), Cause: cause}
	db.databaseAnomalyMu.Lock()
	if db.databaseAnomalies == nil {
		db.databaseAnomalies = make(map[string]DatabaseAnomaly)
	}
	if existing, found := db.databaseAnomalies[database]; found {
		db.databaseAnomalyMu.Unlock()
		return existing
	}
	db.databaseAnomalies[database] = anomaly
	handler := db.databaseAnomalyHook
	db.databaseAnomalyMu.Unlock()
	if handler != nil {
		handler(anomaly)
	}
	return anomaly
}

var (
	createTablePattern = regexp.MustCompile(`(?is)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)`)
	alterAddPattern    = regexp.MustCompile(`(?is)\bALTER\s+TABLE\s+([^\s]+)\s+ADD\s+(?:COLUMN\s+)?([^\s,;]+)`)
)

func (db *DB) recordExpectedSchema(database, query string) {
	definitions := parseExpectedSchema(query)
	if len(definitions) == 0 {
		return
	}
	db.schemaMu.Lock()
	defer db.schemaMu.Unlock()
	if db.expectedSchema == nil {
		db.expectedSchema = make(map[string]map[string]map[string]struct{})
	}
	if db.expectedSchema[database] == nil {
		db.expectedSchema[database] = make(map[string]map[string]struct{})
	}
	for table, columns := range definitions {
		if db.expectedSchema[database][table] == nil {
			db.expectedSchema[database][table] = make(map[string]struct{})
		}
		for column := range columns {
			db.expectedSchema[database][table][column] = struct{}{}
		}
	}
}

func (db *DB) recordExecutedSchema(database, query string) {
	db.schemaMu.RLock()
	tracking := db.trackSchemaExec
	db.schemaMu.RUnlock()
	if tracking {
		db.recordExpectedSchema(database, query)
	}
}

func parseExpectedSchema(query string) map[string]map[string]struct{} {
	definitions := make(map[string]map[string]struct{})
	for _, match := range createTablePattern.FindAllStringSubmatchIndex(query, -1) {
		table := normalizeSchemaIdentifier(query[match[2]:match[3]])
		open := strings.Index(query[match[1]:], "(")
		if table == "" || open < 0 {
			continue
		}
		open += match[1]
		close := matchingDDLParen(query, open)
		if close < 0 {
			continue
		}
		columns := parseDDLColumns(query[open+1 : close])
		if len(columns) > 0 {
			if definitions[table] == nil {
				definitions[table] = make(map[string]struct{})
			}
			for column := range columns {
				definitions[table][column] = struct{}{}
			}
		}
	}
	for _, match := range alterAddPattern.FindAllStringSubmatch(query, -1) {
		table := normalizeSchemaIdentifier(match[1])
		column := normalizeSchemaIdentifier(match[2])
		if table == "" || column == "" || isDDLConstraint(column) {
			continue
		}
		if definitions[table] == nil {
			definitions[table] = make(map[string]struct{})
		}
		definitions[table][column] = struct{}{}
	}
	return definitions
}

func parseDDLColumns(definition string) map[string]struct{} {
	columns := make(map[string]struct{})
	for _, item := range splitDDLItems(definition) {
		name := firstDDLIdentifier(item)
		if name == "" || isDDLConstraint(name) {
			continue
		}
		columns[normalizeSchemaIdentifier(name)] = struct{}{}
	}
	return columns
}

func splitDDLItems(value string) []string {
	items := make([]string, 0)
	start, depth := 0, 0
	var quote byte
	for index := 0; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch current {
		case '\'', '"', '`':
			quote = current
		case '[':
			quote = ']'
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				items = append(items, value[start:index])
				start = index + 1
			}
		}
	}
	if strings.TrimSpace(value[start:]) != "" {
		items = append(items, value[start:])
	}
	return items
}

func matchingDDLParen(value string, open int) int {
	depth := 0
	var quote byte
	for index := open; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch current {
		case '\'', '"', '`':
			quote = current
		case '[':
			quote = ']'
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func firstDDLIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "--") {
		if end := strings.IndexByte(value, '\n'); end >= 0 {
			value = strings.TrimSpace(value[end+1:])
		}
	}
	if value == "" {
		return ""
	}
	switch value[0] {
	case '"', '`':
		if end := strings.IndexByte(value[1:], value[0]); end >= 0 {
			return value[1 : end+1]
		}
	case '[':
		if end := strings.IndexByte(value[1:], ']'); end >= 0 {
			return value[1 : end+1]
		}
	}
	end := 0
	for end < len(value) && (value[end] == '_' || value[end] == '$' || value[end] >= 'a' && value[end] <= 'z' || value[end] >= 'A' && value[end] <= 'Z' || value[end] >= '0' && value[end] <= '9') {
		end++
	}
	return value[:end]
}

func normalizeSchemaIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if dot := strings.LastIndexByte(value, '.'); dot >= 0 {
		value = value[dot+1:]
	}
	value = strings.Trim(value, `"`+"`"+"[]")
	return strings.ToLower(value)
}

func isDDLConstraint(value string) bool {
	switch strings.ToUpper(strings.Trim(value, `"`+"`"+"[]")) {
	case "CONSTRAINT", "PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "INDEX", "KEY", "EXCLUDE":
		return true
	default:
		return false
	}
}

// CheckDatabaseHealth runs the active driver's scheduled check and schema comparison.
func (db *DB) CheckDatabaseHealth() error {
	handles := []struct {
		name   string
		handle *sql.DB
	}{{name: databaseServer, handle: db.writeDB}}
	if db.userWrite != nil && db.userWrite != db.writeDB {
		handles = append(handles, struct {
			name   string
			handle *sql.DB
		}{name: databaseUsers, handle: db.userWrite})
	}
	for _, item := range handles {
		if err := db.checkHandleIntegrity(item.name, item.handle); err != nil {
			return err
		}
	}
	return db.ValidateSchema()
}

func (db *DB) checkHandleIntegrity(database string, handle *sql.DB) error {
	if handle == nil {
		return db.raiseDatabaseAnomaly(database, "integrity_check", "handle_unavailable", nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch db.Driver {
	case "sqlite", "libsql":
		rows, err := handle.QueryContext(ctx, "PRAGMA integrity_check")
		if err != nil {
			db.observeDatabaseError(database, err)
			return err
		}
		integrityFailed := false
		integrityResults := 0
		for rows.Next() {
			var result string
			if err := rows.Scan(&result); err != nil {
				_ = rows.Close()
				db.observeDatabaseError(database, err)
				return err
			}
			integrityResults++
			integrityFailed = integrityFailed || !strings.EqualFold(result, "ok")
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			db.observeDatabaseError(database, err)
			return err
		}
		if err := rows.Close(); err != nil {
			db.observeDatabaseError(database, err)
			return err
		}
		if integrityResults == 0 || integrityFailed {
			return db.raiseDatabaseAnomaly(database, "integrity_check", "failed", nil)
		}
		rows, err = handle.QueryContext(ctx, "PRAGMA foreign_key_check")
		if err != nil {
			db.observeDatabaseError(database, err)
			return err
		}
		foreignKeyFailed := rows.Next()
		rowErr := rows.Err()
		closeErr := rows.Close()
		if rowErr != nil {
			db.observeDatabaseError(database, rowErr)
			return rowErr
		}
		if closeErr != nil {
			db.observeDatabaseError(database, closeErr)
			return closeErr
		}
		if foreignKeyFailed {
			return db.raiseDatabaseAnomaly(database, "foreign_key_check", "violation", nil)
		}
	case "mysql":
		for table := range db.expectedTables(database) {
			rows, err := handle.QueryContext(ctx, "CHECK TABLE `"+strings.ReplaceAll(table, "`", "``")+"`")
			if err != nil {
				db.observeDatabaseError(database, err)
				return err
			}
			checkResults := 0
			for rows.Next() {
				var checkedTable, operation, messageType, message string
				if err := rows.Scan(&checkedTable, &operation, &messageType, &message); err != nil {
					_ = rows.Close()
					db.observeDatabaseError(database, err)
					return err
				}
				checkResults++
				if strings.EqualFold(messageType, "error") || strings.EqualFold(messageType, "status") && !strings.EqualFold(message, "OK") {
					_ = rows.Close()
					return db.raiseDatabaseAnomaly(database, "integrity_check", "check_table_failed", nil)
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				db.observeDatabaseError(database, err)
				return err
			}
			if err := rows.Close(); err != nil {
				db.observeDatabaseError(database, err)
				return err
			}
			if checkResults == 0 {
				return db.raiseDatabaseAnomaly(database, "integrity_check", "check_table_empty", nil)
			}
		}
	case "sqlserver":
		rows, err := handle.QueryContext(ctx, "DBCC CHECKDB WITH NO_INFOMSGS, ALL_ERRORMSGS")
		if err != nil {
			db.observeDatabaseError(database, err)
			return err
		}
		failed := rows.Next()
		rowErr := rows.Err()
		closeErr := rows.Close()
		if rowErr != nil {
			db.observeDatabaseError(database, rowErr)
			return rowErr
		}
		if closeErr != nil {
			db.observeDatabaseError(database, closeErr)
			return closeErr
		}
		if failed {
			return db.raiseDatabaseAnomaly(database, "integrity_check", "checkdb_failed", nil)
		}
	}
	return nil
}

// ValidateSchema confirms that every table and column issued by this binary exists.
func (db *DB) ValidateSchema() error {
	db.schemaMu.RLock()
	expected := make(map[string]map[string]map[string]struct{}, len(db.expectedSchema))
	for database, tables := range db.expectedSchema {
		expected[database] = make(map[string]map[string]struct{}, len(tables))
		for table, columns := range tables {
			expected[database][table] = make(map[string]struct{}, len(columns))
			for column := range columns {
				expected[database][table][column] = struct{}{}
			}
		}
	}
	db.schemaMu.RUnlock()
	for database, tables := range expected {
		handle := db.writeDB
		if database == databaseUsers && db.userWrite != nil && db.userWrite != db.writeDB {
			handle = db.userWrite
		}
		for table, columns := range tables {
			actual, err := db.tableColumns(handle, table)
			if err != nil {
				db.observeDatabaseError(database, err)
				return err
			}
			if len(actual) == 0 {
				return db.raiseDatabaseAnomaly(database, "schema_check", "table_missing:"+table, nil)
			}
			for column := range columns {
				if _, exists := actual[column]; !exists {
					return db.raiseDatabaseAnomaly(database, "schema_check", "column_missing:"+table+"."+column, nil)
				}
			}
		}
	}
	return nil
}

func (db *DB) expectedTables(database string) map[string]map[string]struct{} {
	db.schemaMu.RLock()
	defer db.schemaMu.RUnlock()
	copy := make(map[string]map[string]struct{}, len(db.expectedSchema[database]))
	for table, columns := range db.expectedSchema[database] {
		copy[table] = columns
	}
	return copy
}

func (db *DB) tableColumns(handle *sql.DB, table string) (map[string]struct{}, error) {
	columns := make(map[string]struct{})
	var rows *sql.Rows
	var err error
	switch db.Driver {
	case "sqlite", "libsql":
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		rows, err = handle.Query("PRAGMA table_info(" + quoted + ")")
	case "pgx", "postgres":
		rows, err = handle.Query(db.Rebind(`SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`), table)
	case "mysql":
		rows, err = handle.Query(db.Rebind(`SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`), table)
	case "sqlserver":
		rows, err = handle.Query(db.Rebind(`SELECT column_name FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ?`), table)
	default:
		return nil, fmt.Errorf("unsupported database driver for schema check")
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var column string
		if db.Driver == "sqlite" || db.Driver == "libsql" {
			var ordinal, notNull, primary int
			var kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&ordinal, &column, &kind, &notNull, &defaultValue, &primary); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&column); err != nil {
			return nil, err
		}
		columns[strings.ToLower(column)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return columns, nil
}
