package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var ErrInvalidUserActivation = errors.New("user activation is invalid, expired, or already used")

const userActivationLifetime = 24 * time.Hour

// EnsureUserActivationSchema adds account lifecycle fields and one-time activation storage.
func (db *DB) EnsureUserActivationSchema() error {
	return ensureSchemaPhases(db.ensureUserActivationSchemaPhase)
}

func (db *DB) ensureUserActivationSchemaPhase(phase schemaPhase) error {
	switch phase {
	case schemaPhaseTables:
		userIDType, err := db.accountIDColumnType("user")
		if err != nil {
			return fmt.Errorf("resolve user activation key type: %w", err)
		}
		if err := db.ensureBuiltinServerRoleTables(); err != nil {
			return fmt.Errorf("ensure regular-user role tables: %w", err)
		}
		if err := db.ensurePasswordResetTable(); err != nil {
			return fmt.Errorf("ensure password reset table: %w", err)
		}
		activityDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS user_activity (
			user_id %s NOT NULL,
			event_type VARCHAR(32) NOT NULL,
			occurred_at TIMESTAMP NOT NULL,
			result VARCHAR(16) NOT NULL,
			request_count BIGINT NOT NULL DEFAULT 1
		)`, userIDType)
		if _, err := db.Exec(activityDDL); err != nil {
			return fmt.Errorf("create user activity schema: %w", err)
		}
		table := db.tableName("user_activations")
		ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id CHAR(36) PRIMARY KEY,
			token_hash CHAR(64) NOT NULL UNIQUE,
			user_id %s NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			used_at TIMESTAMP
		)`, table, userIDType)
		if _, err := db.Exec(ddl); err != nil {
			return fmt.Errorf("create user activation schema: %w", err)
		}
	case schemaPhaseColumns:
		if err := db.ensureUserRoleIDColumn(); err != nil {
			return fmt.Errorf("add users.role_id: %w", err)
		}
		for _, column := range []struct{ name, typeSQL string }{
			{"account_status", "VARCHAR(24) NOT NULL DEFAULT 'active'"},
			{"enabled", "BOOLEAN NOT NULL DEFAULT TRUE"},
			{"moderation_deleted_at", "TIMESTAMP"},
			{"moderation_purge_after", "TIMESTAMP"},
			{"password_changed_at", "TIMESTAMP"},
		} {
			exists, err := db.userColumnExists(column.name)
			if err != nil {
				return fmt.Errorf("inspect users.%s: %w", column.name, err)
			}
			if exists {
				continue
			}
			if _, err := db.Exec(fmt.Sprintf("ALTER TABLE users ADD COLUMN %s %s", column.name, column.typeSQL)); err != nil {
				return fmt.Errorf("add users.%s: %w", column.name, err)
			}
		}
	case schemaPhaseData:
		if err := db.ensureNullableUserPasswordHash(); err != nil {
			return fmt.Errorf("make users.password_hash nullable: %w", err)
		}
		if err := db.seedBuiltinServerRoles(); err != nil {
			return fmt.Errorf("seed regular-user roles: %w", err)
		}
		if err := db.ensureCustomUserRolesConstraint(); err != nil {
			return fmt.Errorf("allow configured regular-user roles: %w", err)
		}
		if err := db.MigrateLegacyPasswordResetRecords(time.Now().UTC()); err != nil {
			return fmt.Errorf("migrate password reset records: %w", err)
		}
		if err := db.backfillUserRoleIDs(); err != nil {
			return fmt.Errorf("backfill regular-user roles: %w", err)
		}
		if err := db.ensureUserRoleIDNotNull(); err != nil {
			return fmt.Errorf("constrain users.role_id: %w", err)
		}
	case schemaPhaseIndexes:
		return db.ensureUserActivationIndexes()
	}
	return nil
}

func (db *DB) ensureUserActivationIndexes() error {
	if err := db.ensureActivationIndex("idx_user_activity_user_time", "user_activity", "user_id, occurred_at"); err != nil {
		return fmt.Errorf("create user activity index: %w", err)
	}
	for _, index := range []struct{ name, table, fields string }{
		{"idx_user_activations_user", "user_activations", "user_id"},
		{"idx_user_activations_expires", "user_activations", "expires_at"},
		{"idx_password_resets_expires", "password_resets", "expires_at"},
	} {
		if err := db.ensureActivationIndex(index.name, index.table, index.fields); err != nil {
			return fmt.Errorf("create user activation index %s: %w", index.name, err)
		}
	}
	return nil
}

func (db *DB) ensureActivationIndex(name, table, fields string) error {
	table = db.tableName(table)
	if db.Driver == "sqlserver" {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, table, name).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		_, err := db.Exec(fmt.Sprintf("CREATE INDEX %s ON %s(%s)", name, table, fields))
		return err
	}
	if db.Driver == "mysql" {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, name).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		_, err := db.Exec(fmt.Sprintf("CREATE INDEX %s ON %s(%s)", name, table, fields))
		return err
	}
	_, err := db.Exec(fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s(%s)", name, table, fields))
	return err
}

func (db *DB) ensurePasswordResetTable() error {
	table := db.tableName("password_resets")
	ownerIDType, err := db.polymorphicOwnerIDType()
	if err != nil {
		return fmt.Errorf("resolve password reset owner key type: %w", err)
	}
	idType := "INTEGER PRIMARY KEY"
	switch db.Driver {
	case "sqlite", "libsql":
		idType = "INTEGER PRIMARY KEY AUTOINCREMENT"
	case "mysql":
		idType = "INTEGER PRIMARY KEY AUTO_INCREMENT"
	case "pgx", "postgres":
		idType = "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY"
	case "sqlserver":
		idType = "BIGINT IDENTITY(1,1) PRIMARY KEY"
	}
	ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id %s,
		token_hash CHAR(64) NOT NULL UNIQUE,
		user_type VARCHAR(16) NOT NULL,
		user_id %s NOT NULL,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP
	)`, table, idType, ownerIDType)
	if _, err := db.Exec(ddl); err != nil {
		return err
	}
	return nil
}

func (db *DB) EnsureUserRoleAssignments(customRoles map[string][]string) error {
	if err := db.ensureBuiltinServerRoles(); err != nil {
		return err
	}
	if err := db.ensureUserRoleIDColumn(); err != nil {
		return err
	}
	if err := db.ensureCustomUserRolesConstraint(); err != nil {
		return err
	}
	if err := db.seedConfiguredRoles(customRoles); err != nil {
		return err
	}
	if err := db.backfillUserRoleIDs(); err != nil {
		return err
	}
	return db.ensureUserRoleIDNotNull()
}

func (db *DB) ensureUserRoleIDColumn() error {
	exists, err := db.userColumnExists("role_id")
	if err != nil || exists {
		return err
	}
	idType := "INTEGER"
	defaultSQL := " DEFAULT 3"
	switch db.Driver {
	case "pgx", "postgres", "sqlserver":
		idType = "BIGINT"
	}
	fkSQL := " REFERENCES " + db.tableName("server_roles") + "(id)"
	if db.Driver == "sqlite" || db.Driver == "libsql" {
		defaultSQL = ""
		fkSQL = ""
	}
	query := fmt.Sprintf("ALTER TABLE users ADD COLUMN role_id %s%s%s", idType, defaultSQL, fkSQL)
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf("ALTER TABLE %s ADD role_id BIGINT DEFAULT (3)%s", db.tableName("users"), fkSQL)
	}
	_, err = db.Exec(query)
	return err
}

func (db *DB) ensureUserRoleIDNotNull() error {
	if db.Driver == "sqlite" {
		return db.migrateSQLiteUserTimezone()
	}
	if db.Driver == "pgx" || db.Driver == "postgres" {
		_, err := db.Exec("ALTER TABLE users ALTER COLUMN role_id SET NOT NULL")
		return err
	}
	if db.Driver == "mysql" {
		_, err := db.Exec("ALTER TABLE users MODIFY COLUMN role_id INTEGER NOT NULL DEFAULT 3")
		return err
	}
	if db.Driver == "sqlserver" {
		_, err := db.Exec("ALTER TABLE " + db.tableName("users") + " ALTER COLUMN role_id BIGINT NOT NULL")
		return err
	}
	return nil
}

func (db *DB) seedConfiguredRoles(customRoles map[string][]string) error {
	table := db.tableName("server_roles")
	seeds := db.tableName("server_role_seeds")
	for name, permissions := range customRoles {
		encoded, err := json.Marshal(permissions)
		if err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		err = db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			var seeded int
			if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE name = ?`, seeds)), name).Scan(&seeded); err != nil {
				return err
			}
			if seeded > 0 {
				return nil
			}
			insertRole := fmt.Sprintf(`INSERT INTO %s (name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, table)
			insertSeed := fmt.Sprintf(`INSERT INTO %s (name, seeded_at) VALUES (?, ?)`, seeds)
			switch db.Driver {
			case "mysql":
				insertRole = strings.Replace(insertRole, "INSERT INTO", "INSERT IGNORE INTO", 1)
				insertSeed = strings.Replace(insertSeed, "INSERT INTO", "INSERT IGNORE INTO", 1)
			case "sqlserver":
				insertRole = `MERGE ` + table + ` WITH (HOLDLOCK) AS target
					USING (SELECT ? AS name, ? AS permissions_json, ? AS builtin, ? AS created_at, ? AS updated_at) AS source
					ON target.name = source.name
					WHEN NOT MATCHED THEN INSERT (name, permissions_json, builtin, created_at, updated_at)
					VALUES (source.name, source.permissions_json, source.builtin, source.created_at, source.updated_at);`
				insertSeed = `MERGE ` + seeds + ` WITH (HOLDLOCK) AS target
					USING (SELECT ? AS name, ? AS seeded_at) AS source ON target.name = source.name
					WHEN NOT MATCHED THEN INSERT (name, seeded_at) VALUES (source.name, source.seeded_at);`
			default:
				insertRole += ` ON CONFLICT(name) DO NOTHING`
				insertSeed += ` ON CONFLICT(name) DO NOTHING`
			}
			if _, err := tx.Exec(db.Rebind(insertRole), name, string(encoded), false, now, now); err != nil {
				return err
			}
			_, err := tx.Exec(db.Rebind(insertSeed), name, now)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) ensureBuiltinServerRoles() error {
	if err := db.ensureBuiltinServerRoleTables(); err != nil {
		return err
	}
	return db.seedBuiltinServerRoles()
}

func (db *DB) ensureBuiltinServerRoleTables() error {
	table := db.tableName("server_roles")
	idType := "INTEGER PRIMARY KEY"
	switch db.Driver {
	case "sqlite":
		idType = "INTEGER PRIMARY KEY AUTOINCREMENT"
	case "mysql":
		idType = "INTEGER PRIMARY KEY AUTO_INCREMENT"
	case "pgx", "postgres":
		idType = "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY"
	}
	ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id %s,
		name VARCHAR(64) NOT NULL UNIQUE,
		permissions_json TEXT NOT NULL DEFAULT '[]',
		builtin BOOLEAN NOT NULL DEFAULT FALSE,
		created_at BIGINT NOT NULL,
		updated_at BIGINT NOT NULL
	)`, table, idType)
	if _, err := db.Exec(ddl); err != nil {
		return err
	}
	seedDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (name VARCHAR(64) PRIMARY KEY, seeded_at BIGINT NOT NULL)`, db.tableName("server_role_seeds"))
	if _, err := db.Exec(seedDDL); err != nil {
		return err
	}
	return nil
}

func (db *DB) seedBuiltinServerRoles() error {
	table := db.tableName("server_roles")
	now := time.Now().UTC().Unix()
	roles := []struct {
		id          int64
		name        string
		permissions string
	}{
		{1, "admin", `["read","write","delete","moderate"]`},
		{2, "moderator", `["read","write","moderate"]`},
		{3, "user", `["read"]`},
	}
	seed := func(insert func(string, ...any) error) error {
		for _, role := range roles {
			var existingName string
			if err := db.QueryRowR(fmt.Sprintf(`SELECT name FROM %s WHERE id = ?`, table), role.id).Scan(&existingName); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			} else if err == nil && existingName != role.name {
				return fmt.Errorf("server role id %d is already assigned to %q", role.id, existingName)
			}
			var existingID int64
			if err := db.QueryRowR(fmt.Sprintf(`SELECT id FROM %s WHERE name = ?`, table), role.name).Scan(&existingID); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			} else if err == nil {
				if existingID != role.id {
					return fmt.Errorf("built-in server role %q has unstable id %d", role.name, existingID)
				}
				continue
			}
			if err := insert(fmt.Sprintf(`INSERT INTO %s (id, name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, table), role.id, role.name, role.permissions, true, now, now); err != nil {
				return err
			}
		}
		return nil
	}
	if db.Driver != "sqlserver" {
		return seed(func(query string, args ...any) error { _, err := db.ExecR(query, args...); return err })
	}
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		return seed(func(_ string, args ...any) error {
			insert := `MERGE ` + table + ` WITH (HOLDLOCK) AS target
				USING (SELECT ? AS id, ? AS name, ? AS permissions_json, ? AS builtin, ? AS created_at, ? AS updated_at) AS source
				ON target.id = source.id
				WHEN NOT MATCHED THEN INSERT (id, name, permissions_json, builtin, created_at, updated_at)
				VALUES (source.id, source.name, source.permissions_json, source.builtin, source.created_at, source.updated_at);`
			_, err := tx.Exec(db.Rebind(insert), args...)
			return err
		})
	})
}

func (db *DB) backfillUserRoleIDs() error {
	users := db.tableName("users")
	roles := db.tableName("server_roles")
	var missing int
	query := fmt.Sprintf(`SELECT COUNT(*) FROM %s u LEFT JOIN %s r ON r.name = LOWER(u.role) WHERE r.id IS NULL`, users, roles)
	if err := db.QueryRowR(query).Scan(&missing); err != nil {
		return err
	}
	if missing != 0 {
		return fmt.Errorf("%d existing user role slugs have no configured server_roles definition", missing)
	}
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`UPDATE account SET role_id = role.id FROM %s AS account JOIN %s AS role ON role.name = LOWER(account.role) WHERE account.role_id IS NULL OR account.role_id <> role.id`, users, roles)
		if err := db.ensureDatabaseWritable(databaseServer); err != nil {
			return err
		}
		_, err := db.writeDB.Exec(rebindSQLServer(query))
		return err
	} else {
		query = fmt.Sprintf(`UPDATE %s AS account SET role_id = (SELECT id FROM %s WHERE name = LOWER(account.role)) WHERE account.role_id IS NULL OR account.role_id <> (SELECT id FROM %s WHERE name = LOWER(account.role))`, users, roles, roles)
	}
	_, err := db.Exec(query)
	return err
}

func (db *DB) ensureNullableUserPasswordHash() error {
	table := db.tableName("users")
	switch db.Driver {
	case "pgx", "postgres":
		var nullable string
		if err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = 'password_hash'`, table).Scan(&nullable); err != nil {
			return err
		}
		if nullable == "NO" {
			_, err := db.Exec(`ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL`)
			return err
		}
	case "mysql":
		var nullable string
		if err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'password_hash'`, table).Scan(&nullable); err != nil {
			return err
		}
		if nullable != "YES" {
			_, err := db.Exec(`ALTER TABLE users MODIFY COLUMN password_hash TEXT NULL DEFAULT NULL`)
			return err
		}
	case "sqlite", "libsql":
		return db.migrateSQLiteUserTimezone()
	case "sqlserver":
		var nullable string
		if err := db.QueryRowR(`SELECT IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = ? AND COLUMN_NAME = 'password_hash'`, sqlServerUnqualifiedTable(table)).Scan(&nullable); err != nil {
			return err
		}
		if nullable == "NO" {
			_, err := db.Exec(`ALTER TABLE ` + table + ` ALTER COLUMN password_hash NVARCHAR(255) NULL`)
			return err
		}
	}
	return nil
}

func (db *DB) ensureCustomUserRolesConstraint() error {
	table := db.tableName("users")
	switch db.Driver {
	case "sqlite", "libsql":
		return db.migrateSQLiteUserTimezone()
	case "pgx", "postgres":
		rows, err := db.QueryR(`SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = to_regclass(?) AND contype = 'c'`, table)
		if err != nil {
			return err
		}
		var names []string
		for rows.Next() {
			var name, definition string
			if err := rows.Scan(&name, &definition); err != nil {
				_ = rows.Close()
				return err
			}
			if strings.Contains(strings.ToLower(definition), "role in") {
				names = append(names, name)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := db.Exec(`ALTER TABLE ` + table + ` DROP CONSTRAINT "` + strings.ReplaceAll(name, `"`, `""`) + `"`); err != nil {
				return err
			}
		}
		return nil
	case "mysql":
		rows, err := db.QueryR(`SELECT tc.CONSTRAINT_NAME, cc.CHECK_CLAUSE FROM information_schema.TABLE_CONSTRAINTS tc JOIN information_schema.CHECK_CONSTRAINTS cc ON cc.CONSTRAINT_SCHEMA = tc.CONSTRAINT_SCHEMA AND cc.CONSTRAINT_NAME = tc.CONSTRAINT_NAME WHERE tc.TABLE_SCHEMA = DATABASE() AND tc.TABLE_NAME = ? AND tc.CONSTRAINT_TYPE = 'CHECK'`, table)
		if err != nil {
			return err
		}
		var names []string
		for rows.Next() {
			var name, definition string
			if err := rows.Scan(&name, &definition); err != nil {
				_ = rows.Close()
				return err
			}
			if strings.Contains(strings.ToLower(definition), "role in") {
				names = append(names, name)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := db.Exec(`ALTER TABLE ` + table + ` DROP CHECK ` + "`" + strings.ReplaceAll(name, "`", "``") + "`"); err != nil {
				return err
			}
		}
		return nil
	case "sqlserver":
		rows, err := db.QueryR(`SELECT name, definition FROM sys.check_constraints WHERE parent_object_id = OBJECT_ID(?)`, table)
		if err != nil {
			return err
		}
		var names []string
		for rows.Next() {
			var name, definition string
			if err := rows.Scan(&name, &definition); err != nil {
				_ = rows.Close()
				return err
			}
			if strings.Contains(strings.ToLower(definition), "role in") {
				names = append(names, name)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, name := range names {
			quotedName := "[" + strings.ReplaceAll(name, "]", "]]") + "]"
			if _, err := db.Exec(`ALTER TABLE ` + table + ` DROP CONSTRAINT ` + quotedName); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

// CreatePendingUserActivation creates a pending account and its one-use token atomically.
func (db *DB) CreatePendingUserActivation(user *User, rawToken string, now time.Time) error {
	if user == nil || rawToken == "" {
		return errors.New("user and activation token are required")
	}
	keyType, err := db.AccountKeyType("user")
	if err != nil {
		return err
	}
	if keyType == AccountKeyText && user.ID == "" {
		user.ID = generateUUID()
	}
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])
	createdAt := now.UTC()
	expiresAt := createdAt.Add(userActivationLifetime)
	table := db.tableName("user_activations")
	roles := db.tableName("server_roles")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var roleID int64
		if err := tx.QueryRow(db.Rebind(db.adaptSQL(fmt.Sprintf(`SELECT id FROM %s WHERE name = ?`, roles))), user.Role).Scan(&roleID); err != nil {
			return fmt.Errorf("resolve regular-user role %q: %w", user.Role, err)
		}
		query := `INSERT INTO users (username, email, password_hash, role, role_id, status, email_verified, account_status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		args := []any{user.Username, user.Email, nil, user.Role, roleID, user.Status, user.EmailVerified, "pending_activation", db.BindTime(createdAt), db.BindTime(createdAt)}
		if keyType == AccountKeyText {
			query = `INSERT INTO users (id, username, email, password_hash, role, role_id, status, email_verified, account_status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
			args = append([]any{user.ID}, args...)
		}
		if keyType == AccountKeyInteger && (db.Driver == "pgx" || db.Driver == "postgres" || db.Driver == "sqlserver") {
			if db.Driver == "sqlserver" {
				query += ` OUTPUT INSERTED.id`
			} else {
				query += ` RETURNING id`
			}
			if err := tx.QueryRow(db.Rebind(db.adaptSQL(query)), args...).Scan(&user.ID); err != nil {
				return err
			}
		} else {
			result, err := tx.Exec(db.Rebind(db.adaptSQL(query)), args...)
			if err != nil {
				return err
			}
			if keyType == AccountKeyInteger {
				id, err := result.LastInsertId()
				if err != nil {
					return err
				}
				user.ID = strconv.FormatInt(id, 10)
			}
		}
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`, table)),
			generateUUID(), tokenHash, user.ID, db.BindTime(createdAt), db.BindTime(expiresAt))
		return err
	})
}

// ActivateUser consumes a valid token and sets the account password atomically.
func (db *DB) ActivateUser(rawToken, passwordHash string, now time.Time) error {
	if rawToken == "" || passwordHash == "" {
		return ErrInvalidUserActivation
	}
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])
	activationTable := db.tableName("user_activations")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var userID string
		var expiresAt time.Time
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT user_id, expires_at FROM %s WHERE token_hash = ? AND used_at IS NULL`, activationTable)), tokenHash).Scan(&userID, &expiresAt); err != nil {
			return ErrInvalidUserActivation
		}
		current := now.UTC()
		if !expiresAt.After(current) {
			return ErrInvalidUserActivation
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, activationTable)), db.BindTime(current), tokenHash, db.BindTime(current))
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return ErrInvalidUserActivation
		}
		result, err = tx.Exec(db.Rebind(`UPDATE users SET password_hash = ?, account_status = 'active', password_changed_at = ?, status = 'active', email_verified = ?, updated_at = ? WHERE id = ? AND account_status = 'pending_activation'`), passwordHash, db.BindTime(current), true, db.BindTime(current), userID)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return ErrInvalidUserActivation
		}
		return nil
	})
}

// ValidateUserActivationToken verifies a token without consuming it.
func (db *DB) ValidateUserActivationToken(rawToken string, now time.Time) error {
	if rawToken == "" {
		return ErrInvalidUserActivation
	}
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])
	var expiresAt time.Time
	err := db.QueryRowR(fmt.Sprintf(`SELECT expires_at FROM %s WHERE token_hash = ? AND used_at IS NULL`, db.tableName("user_activations")), tokenHash).Scan(&expiresAt)
	if err != nil || !expiresAt.After(now.UTC()) {
		return ErrInvalidUserActivation
	}
	return nil
}
