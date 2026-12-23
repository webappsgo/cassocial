package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type passkeyTimestampColumn struct {
	legacy  string
	name    string
	notNull bool
}

var passkeyTimestampColumns = []passkeyTimestampColumn{
	{legacy: "created_at", name: "created_at", notNull: true},
	{legacy: "pending_expires_at", name: "pending_expires_at"},
	{legacy: "last_used_at", name: "last_used"},
}

func (db *DB) migratePasskeyTimestampColumns() error {
	for _, column := range passkeyTimestampColumns {
		if db.Driver == "mysql" {
			if err := db.migrateMySQLPasskeyTimestamp(column); err != nil {
				return fmt.Errorf("migrate passkeys.%s: %w", column.name, err)
			}
			continue
		}
		if db.Driver == "sqlite" || db.Driver == "libsql" {
			if err := db.migrateSQLitePasskeyTimestamps(); err != nil {
				return err
			}
			return nil
		}
		if err := db.migrateTransactionalPasskeyTimestamp(column); err != nil {
			return fmt.Errorf("migrate passkeys.%s: %w", column.name, err)
		}
	}
	return nil
}

func (db *DB) passkeyColumnType(name string) (string, bool, error) {
	table := db.tableName("passkeys")
	if db.Driver == "sqlite" || db.Driver == "libsql" {
		handle := db.writeDB
		if db.usesSplitSQLite() {
			handle = db.userWrite
		}
		rows, err := handle.Query("PRAGMA table_info(" + quoteSQLiteIdentifier(table) + ")")
		if err != nil {
			return "", false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primary int
			var column, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primary); err != nil {
				return "", false, err
			}
			if strings.EqualFold(column, name) {
				return dataType, true, rows.Err()
			}
		}
		return "", false, rows.Err()
	}
	var dataType string
	var err error
	switch db.Driver {
	case "postgres", "pgx":
		err = db.QueryRowR(`SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = ? AND a.attname = ? AND NOT a.attisdropped`, table, name).Scan(&dataType)
	case "mysql":
		err = db.QueryRowR(`SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, name).Scan(&dataType)
	case "sqlserver":
		err = db.QueryRowR(`SELECT data_type FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`, sqlServerUnqualifiedTable(table), name).Scan(&dataType)
	default:
		return "", false, fmt.Errorf("unsupported database driver %q", db.Driver)
	}
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return dataType, err == nil, err
}

func isIntegerSQLType(dataType string) bool {
	return strings.Contains(strings.ToLower(dataType), "int")
}

func (db *DB) migrateSQLitePasskeyTimestamps() error {
	table := quoteSQLiteIdentifier(db.tableName("passkeys"))
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		for _, column := range passkeyTimestampColumns {
			dataType, exists, err := sqlitePasskeyColumnTypeTx(tx, table, column.name)
			if err != nil {
				return err
			}
			legacyName := column.legacy + "_legacy"
			legacyType, legacyExists, err := sqlitePasskeyColumnTypeTx(tx, table, legacyName)
			if err != nil {
				return err
			}
			if exists && isIntegerSQLType(dataType) {
				if legacyExists {
					if err := backfillSQLitePasskeyTimestamp(tx, table, column.name, legacyName); err != nil {
						return err
					}
				}
				continue
			}
			if exists && column.legacy == column.name {
				if !legacyExists {
					if _, err := tx.Exec(fmt.Sprintf(`ALTER TABLE %s RENAME COLUMN %s TO %s`, table, quoteSQLiteIdentifier(column.name), quoteSQLiteIdentifier(legacyName))); err != nil {
						return err
					}
					legacyType, legacyExists = dataType, true
				}
				exists = false
			} else if column.legacy != column.name {
				oldType, oldExists, err := sqlitePasskeyColumnTypeTx(tx, table, column.legacy)
				if err != nil {
					return err
				}
				if oldExists {
					if !legacyExists {
						if _, err := tx.Exec(fmt.Sprintf(`ALTER TABLE %s RENAME COLUMN %s TO %s`, table, quoteSQLiteIdentifier(column.legacy), quoteSQLiteIdentifier(legacyName))); err != nil {
							return err
						}
						legacyType, legacyExists = oldType, true
					}
				}
			}
			if !exists {
				declaration := "INTEGER"
				if column.notNull {
					declaration = "INTEGER NOT NULL DEFAULT 0"
				}
				if _, err := tx.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, quoteSQLiteIdentifier(column.name), declaration)); err != nil {
					return err
				}
			}
			if legacyExists {
				if err := backfillSQLitePasskeyTimestamp(tx, table, column.name, legacyName); err != nil {
					return fmt.Errorf("convert legacy %s type %q: %w", column.legacy, legacyType, err)
				}
			}
		}
		return nil
	})
}

func sqlitePasskeyColumnTypeTx(tx *sql.Tx, table, name string) (string, bool, error) {
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return "", false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid, notNull, primary int
		var column, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primary); err != nil {
			return "", false, err
		}
		if strings.EqualFold(column, name) {
			return dataType, true, rows.Err()
		}
	}
	return "", false, rows.Err()
}

func backfillSQLitePasskeyTimestamp(tx *sql.Tx, table, target, legacy string) error {
	query := fmt.Sprintf(`UPDATE %s SET %s = CASE WHEN typeof(%s) IN ('integer', 'real') THEN CAST(%s AS INTEGER) ELSE CAST(strftime('%%s', %s) AS INTEGER) END WHERE %s IS NOT NULL`, table, quoteSQLiteIdentifier(target), quoteSQLiteIdentifier(legacy), quoteSQLiteIdentifier(legacy), quoteSQLiteIdentifier(legacy), quoteSQLiteIdentifier(legacy))
	_, err := tx.Exec(query)
	return err
}

func (db *DB) migrateTransactionalPasskeyTimestamp(column passkeyTimestampColumn) error {
	table := db.tableName("passkeys")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		legacyType, legacyExists, err := passkeyColumnTypeTx(tx, db, table, column.legacy)
		if err != nil {
			return err
		}
		dataType, exists, err := passkeyColumnTypeTx(tx, db, table, column.name)
		if err != nil {
			return err
		}
		if column.legacy != column.name && legacyExists && !exists {
			if db.Driver == "sqlserver" {
				return migrateSQLServerPasskeyTimestampTx(tx, db, table, column, column.legacy)
			}
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`ALTER TABLE %s RENAME COLUMN %s TO %s`, table, column.legacy, column.name))); err != nil {
				return err
			}
			dataType, exists = legacyType, true
		}
		if !exists {
			declaration := "BIGINT NULL"
			if column.notNull {
				declaration = "BIGINT NOT NULL DEFAULT 0"
			}
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column.name, declaration))); err != nil {
				return err
			}
			return nil
		}
		if isIntegerSQLType(dataType) {
			return nil
		}
		if db.Driver == "sqlserver" {
			return migrateSQLServerPasskeyTimestampTx(tx, db, table, column, column.name)
		}
		if column.notNull {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s DROP DEFAULT`, table, column.name))); err != nil {
				return err
			}
		}
		query := fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s TYPE BIGINT USING FLOOR(EXTRACT(EPOCH FROM %s))::BIGINT`, table, column.name, column.name)
		if _, err := tx.Exec(db.Rebind(query)); err != nil {
			return err
		}
		if column.notNull {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s SET DEFAULT FLOOR(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP))::BIGINT`, table, column.name))); err != nil {
				return err
			}
		}
		return nil
	})
}

func passkeyColumnTypeTx(tx *sql.Tx, db *DB, table, name string) (string, bool, error) {
	var dataType string
	var err error
	switch db.Driver {
	case "postgres", "pgx":
		err = tx.QueryRow(db.Rebind(`SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = ? AND a.attname = ? AND NOT a.attisdropped`), sqlServerUnqualifiedTable(table), name).Scan(&dataType)
	case "sqlserver":
		err = tx.QueryRow(db.Rebind(`SELECT data_type FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`), sqlServerUnqualifiedTable(table), name).Scan(&dataType)
	default:
		return "", false, fmt.Errorf("unsupported transactional driver %q", db.Driver)
	}
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return dataType, err == nil, err
}

func migrateSQLServerPasskeyTimestampTx(tx *sql.Tx, db *DB, table string, column passkeyTimestampColumn, source string) error {
	shadow := column.name + "_unix_migration"
	_, shadowExists, err := passkeyColumnTypeTx(tx, db, table, shadow)
	if err != nil {
		return err
	}
	if !shadowExists {
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`ALTER TABLE %s ADD %s BIGINT NULL`, table, shadow))); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET %s = DATEDIFF_BIG(SECOND, CONVERT(datetime2, '1970-01-01T00:00:00', 126), %s) WHERE %s IS NOT NULL`, table, shadow, source, source))); err != nil {
		return err
	}
	legacyName := column.name + "_legacy"
	_, legacyExists, err := passkeyColumnTypeTx(tx, db, table, legacyName)
	if err != nil {
		return err
	}
	if !legacyExists {
		if err := renameSQLServerPasskeyColumn(tx, db, table, source, legacyName); err != nil {
			return err
		}
	}
	if err := renameSQLServerPasskeyColumn(tx, db, table, shadow, column.name); err != nil {
		return err
	}
	if column.notNull {
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s BIGINT NOT NULL`, table, column.name))); err != nil {
			return err
		}
	}
	return nil
}

func renameSQLServerPasskeyColumn(tx *sql.Tx, db *DB, table, oldName, newName string) error {
	_, err := tx.Exec(db.Rebind(`EXEC sp_rename @objname = ?, @newname = ?, @objtype = 'COLUMN'`), table+"."+oldName, newName)
	return err
}

func (db *DB) migrateMySQLPasskeyTimestamp(column passkeyTimestampColumn) error {
	table := db.tableName("passkeys")
	targetType, targetExists, err := db.passkeyColumnType(column.name)
	if err != nil {
		return err
	}
	_, legacyExists, err := db.passkeyColumnType(column.legacy)
	if err != nil {
		return err
	}
	if targetExists && isIntegerSQLType(targetType) {
		return nil
	}
	shadow := column.name + "_unix_migration"
	shadowType, shadowExists, err := db.passkeyColumnType(shadow)
	if err != nil {
		return err
	}
	if !shadowExists {
		if _, err := db.ExecR(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s BIGINT NULL`, table, shadow)); err != nil {
			return err
		}
		shadowType, shadowExists = "bigint", true
	}
	if !isIntegerSQLType(shadowType) {
		return fmt.Errorf("unexpected migration column type %q", shadowType)
	}
	if legacyExists {
		if _, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET %s = FLOOR(UNIX_TIMESTAMP(%s)) WHERE %s IS NOT NULL`, table, shadow, column.legacy, column.legacy)); err != nil {
			return err
		}
	} else if !shadowExists {
		return fmt.Errorf("legacy column %s is missing", column.legacy)
	}
	if legacyExists {
		if _, err := db.ExecR(fmt.Sprintf(`ALTER TABLE %s DROP COLUMN %s`, table, column.legacy)); err != nil {
			return err
		}
	}
	declaration := "BIGINT NULL"
	if column.notNull {
		declaration = "BIGINT NOT NULL"
	}
	_, err = db.ExecR(fmt.Sprintf(`ALTER TABLE %s CHANGE COLUMN %s %s %s`, table, shadow, column.name, declaration))
	return err
}
