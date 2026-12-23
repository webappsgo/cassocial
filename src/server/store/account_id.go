package store

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

var ErrInvalidAccountID = fmt.Errorf("invalid account ID")

// AccountKeyType describes the stored primary-key representation for one
// account table. It is discovered from the live schema and never inferred
// from an account ID value.
type AccountKeyType string

const (
	AccountKeyInteger AccountKeyType = "integer"
	AccountKeyText    AccountKeyType = "text"

	userIDDDLTypePlaceholder  = "{{USER_ID_TYPE}}"
	adminIDDDLTypePlaceholder = "{{ADMIN_ID_TYPE}}"
	ownerIDDDLTypePlaceholder = "{{ACCOUNT_OWNER_ID_TYPE}}"
)

func accountTable(kind string) (string, error) {
	switch kind {
	case "admin":
		return "admins", nil
	case "user":
		return "users", nil
	default:
		return "", fmt.Errorf("unsupported account kind %q", kind)
	}
}

// AccountKeyType returns the stored key representation for an admin or user.
// The query follows the same table routing and prefix rules as account CRUD.
func (db *DB) AccountKeyType(kind string) (AccountKeyType, error) {
	db.accountKeyMu.RLock()
	cached, ok := db.accountKeyTypes[kind]
	db.accountKeyMu.RUnlock()
	if ok {
		return cached, nil
	}
	declaredType, err := db.accountKeyColumnType(kind)
	if err != nil {
		return "", err
	}
	keyType, err := accountKeyTypeFromSQL(declaredType)
	if err != nil {
		return "", fmt.Errorf("inspect %s.id type %q: %w", kind, declaredType, err)
	}
	db.accountKeyMu.Lock()
	if db.accountKeyTypes == nil {
		db.accountKeyTypes = make(map[string]AccountKeyType, 2)
	}
	db.accountKeyTypes[kind] = keyType
	db.accountKeyMu.Unlock()
	return keyType, nil
}

func (db *DB) accountIDColumnType(kind string) (string, error) {
	declaredType, err := db.accountKeyColumnType(kind)
	if err != nil {
		return "", err
	}
	if _, err := accountKeyTypeFromSQL(declaredType); err != nil {
		return "", fmt.Errorf("unsupported %s account key declaration %q", kind, declaredType)
	}
	return declaredType, nil
}

func (db *DB) resolveAccountIDDDL(sql string) (string, error) {
	for _, item := range []struct {
		placeholder string
		kind        string
	}{
		{userIDDDLTypePlaceholder, "user"},
		{adminIDDDLTypePlaceholder, "admin"},
	} {
		if !strings.Contains(sql, item.placeholder) {
			continue
		}
		columnType, err := db.accountIDColumnType(item.kind)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", item.placeholder, err)
		}
		sql = strings.ReplaceAll(sql, item.placeholder, columnType)
	}
	if strings.Contains(sql, ownerIDDDLTypePlaceholder) {
		columnType, err := db.polymorphicOwnerIDType()
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", ownerIDDDLTypePlaceholder, err)
		}
		sql = strings.ReplaceAll(sql, ownerIDDDLTypePlaceholder, columnType)
	}
	return sql, nil
}

// accountKeyColumnType returns the live SQL declaration, including a text
// key's width where the database exposes it. Reference columns use this exact
// declaration so upgrades retain compatible foreign-key types.
func (db *DB) accountKeyColumnType(kind string) (string, error) {
	table, err := accountTable(kind)
	if err != nil {
		return "", err
	}
	db.accountKeyMu.RLock()
	cached, ok := db.accountKeyColumns[kind]
	db.accountKeyMu.RUnlock()
	if ok {
		return cached, nil
	}

	handle, _ := db.routeSQL("SELECT id FROM " + table)
	if handle == nil {
		return "", fmt.Errorf("route account table %q", table)
	}
	physicalTable := db.tableName(table)
	var declaredType string
	switch db.Driver {
	case "sqlite", "libsql":
		rows, queryErr := handle.Query(`PRAGMA table_info("` + physicalTable + `")`)
		if queryErr != nil {
			return "", fmt.Errorf("inspect %s.id type: %w", table, queryErr)
		}
		defer func() { _ = rows.Close() }()
		found := false
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if scanErr := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); scanErr != nil {
				return "", fmt.Errorf("read %s schema: %w", table, scanErr)
			}
			if strings.EqualFold(name, "id") {
				declaredType = columnType
				found = true
				break
			}
		}
		if err := rows.Err(); err != nil {
			return "", fmt.Errorf("read %s schema: %w", table, err)
		}
		if !found {
			return "", fmt.Errorf("account table %q has no id column", physicalTable)
		}
	case "pgx", "postgres":
		err = handle.QueryRow(`SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = $1 AND a.attname = 'id' AND NOT a.attisdropped`, physicalTable).Scan(&declaredType)
	case "mysql":
		err = handle.QueryRow(`SELECT column_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'id'`, physicalTable).Scan(&declaredType)
	case "sqlserver":
		var dataType string
		var maxLength sql.NullInt64
		schemaName, tableName := sqlServerMetadataName(physicalTable)
		err = handle.QueryRow(`SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = @p1 AND TABLE_NAME = @p2 AND COLUMN_NAME = 'id'`, schemaName, tableName).Scan(&dataType, &maxLength)
		declaredType = dataType
		if err == nil && maxLength.Valid && maxLength.Int64 > 0 && (strings.EqualFold(dataType, "varchar") || strings.EqualFold(dataType, "nvarchar") || strings.EqualFold(dataType, "char") || strings.EqualFold(dataType, "nchar")) {
			declaredType = fmt.Sprintf("%s(%d)", dataType, maxLength.Int64)
		}
	default:
		return "", fmt.Errorf("unsupported account-key metadata driver %q", db.Driver)
	}
	if err != nil {
		return "", fmt.Errorf("inspect %s.id type: %w", table, err)
	}
	db.accountKeyMu.Lock()
	if db.accountKeyColumns == nil {
		db.accountKeyColumns = make(map[string]string, 2)
	}
	db.accountKeyColumns[kind] = declaredType
	db.accountKeyMu.Unlock()
	return declaredType, nil
}

func sqlServerMetadataName(physicalTable string) (string, string) {
	schemaName, tableName, found := strings.Cut(physicalTable, ".")
	if !found {
		return "dbo", physicalTable
	}
	return strings.Trim(schemaName, "[]`\""), strings.Trim(tableName, "[]`\"")
}

func sqlServerInsertOutputID(query string) string {
	index := strings.Index(strings.ToUpper(query), "VALUES")
	if index < 0 {
		return query
	}
	return query[:index] + "OUTPUT INSERTED.id " + query[index:]
}

func accountKeyTypeFromSQL(declaredType string) (AccountKeyType, error) {
	typeName := strings.ToLower(strings.TrimSpace(declaredType))
	if base, _, found := strings.Cut(typeName, "("); found {
		typeName = strings.TrimSpace(base)
	}
	if fields := strings.Fields(typeName); len(fields) > 1 {
		typeName = fields[0]
	}
	switch typeName {
	case "integer", "int", "int2", "int4", "int8", "bigint", "smallint", "tinyint", "mediumint", "serial", "bigserial":
		return AccountKeyInteger, nil
	case "text", "varchar", "character varying", "nvarchar", "char", "character", "nchar":
		return AccountKeyText, nil
	default:
		return "", fmt.Errorf("unsupported account key type")
	}
}

// AccountIDArg returns a parameter with the type required by the account
// table's stored key. Text keys are passed through unchanged, including
// numeric-looking values from legacy databases.
func (db *DB) AccountIDArg(kind, raw string) (any, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty %s ID", ErrInvalidAccountID, kind)
	}
	keyType, err := db.AccountKeyType(kind)
	if err != nil {
		return nil, err
	}
	if keyType == AccountKeyText {
		return raw, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return nil, fmt.Errorf("%w: invalid %s ID", ErrInvalidAccountID, kind)
	}
	return id, nil
}

func (db *DB) polymorphicAccountIDArg(kind, raw string) (any, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty %s ID", ErrInvalidAccountID, kind)
	}
	ownerType, err := db.polymorphicOwnerIDType()
	if err != nil {
		return nil, err
	}
	keyType, err := accountKeyTypeFromSQL(ownerType)
	if err != nil {
		return nil, fmt.Errorf("unsupported polymorphic owner ID type %q", ownerType)
	}
	if keyType == AccountKeyText {
		return raw, nil
	}
	return db.AccountIDArg(kind, raw)
}
