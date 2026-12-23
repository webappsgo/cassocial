package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrBuiltinRole = errors.New("built-in roles are immutable")
var ErrRoleNotFound = errors.New("role not found")
var ErrRoleInUse = errors.New("role replacement is invalid")

type ServerRole struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	Builtin     bool     `json:"builtin"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

func (db *DB) ListServerRoles() ([]ServerRole, error) {
	rows, err := db.QueryR(fmt.Sprintf(`SELECT id, name, permissions_json, builtin, created_at, updated_at FROM %s ORDER BY id`, db.tableName("server_roles")))
	if err != nil {
		return nil, err
	}
	roles := []ServerRole{}
	for rows.Next() {
		role, err := scanServerRole(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return roles, nil
}

func (db *DB) GetServerRole(id int64) (ServerRole, error) {
	return scanServerRole(db.QueryRowR(fmt.Sprintf(`SELECT id, name, permissions_json, builtin, created_at, updated_at FROM %s WHERE id = ?`, db.tableName("server_roles")), id))
}

func (db *DB) ServerRoleNameExists(name string) (bool, error) {
	var count int
	err := db.QueryRowR(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE name = ?`, db.tableName("server_roles")), name).Scan(&count)
	return count > 0, err
}

func (db *DB) ServerRoleID(name string) (int64, error) {
	var id int64
	err := db.QueryRowR(fmt.Sprintf(`SELECT id FROM %s WHERE name = ?`, db.tableName("server_roles")), name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrRoleNotFound
	}
	return id, err
}

type serverRoleScanner interface{ Scan(...any) error }

func scanServerRole(scanner serverRoleScanner) (ServerRole, error) {
	var role ServerRole
	var raw string
	if err := scanner.Scan(&role.ID, &role.Name, &raw, &role.Builtin, &role.CreatedAt, &role.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerRole{}, ErrRoleNotFound
		}
		return ServerRole{}, err
	}
	if err := json.Unmarshal([]byte(raw), &role.Permissions); err != nil {
		return ServerRole{}, fmt.Errorf("decode role permissions: %w", err)
	}
	return role, nil
}

func (db *DB) CreateServerRole(name string, permissions []string) (ServerRole, error) {
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return ServerRole{}, err
	}
	now := time.Now().UTC().Unix()
	query := fmt.Sprintf(`INSERT INTO %s (name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, db.tableName("server_roles"))
	var id int64
	switch db.Driver {
	case "pgx", "postgres":
		err = db.QueryRowR(query+` RETURNING id`, name, string(encoded), false, now, now).Scan(&id)
	case "sqlserver":
		err = db.QueryRowR(sqlServerInsertOutputID(query), name, string(encoded), false, now, now).Scan(&id)
	default:
		var result sql.Result
		result, err = db.ExecR(query, name, string(encoded), false, now, now)
		if err == nil {
			id, err = result.LastInsertId()
		}
	}
	if err != nil {
		return ServerRole{}, err
	}
	return db.GetServerRole(id)
}

func (db *DB) UpdateServerRole(id int64, name string, permissions []string) (ServerRole, error) {
	var builtin bool
	if err := db.QueryRowR(fmt.Sprintf(`SELECT builtin FROM %s WHERE id = ?`, db.tableName("server_roles")), id).Scan(&builtin); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerRole{}, ErrRoleNotFound
		}
		return ServerRole{}, err
	}
	if builtin {
		return ServerRole{}, ErrBuiltinRole
	}
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return ServerRole{}, err
	}
	result, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET name = ?, permissions_json = ?, updated_at = ? WHERE id = ? AND builtin = ?`, db.tableName("server_roles")), name, string(encoded), time.Now().UTC().Unix(), id, false)
	if err != nil {
		return ServerRole{}, err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return ServerRole{}, ErrRoleNotFound
	}
	return db.GetServerRole(id)
}

func (db *DB) DeleteServerRole(id, replacementID int64) error {
	if id == replacementID || replacementID < 1 {
		return ErrRoleInUse
	}
	roles := db.tableName("server_roles")
	users := db.tableName("users")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var builtin bool
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT builtin FROM %s WHERE id = ?`, roles)), id).Scan(&builtin); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRoleNotFound
			}
			return err
		}
		if builtin {
			return ErrBuiltinRole
		}
		var replacementName string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT name FROM %s WHERE id = ?`, roles)), replacementID).Scan(&replacementName); err != nil {
			return ErrRoleInUse
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET role_id = ?, role = ? WHERE role_id = ?`, users)), replacementID, replacementName, id); err != nil {
			return err
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ? AND builtin = ?`, roles)), id, false)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return ErrRoleNotFound
		}
		return nil
	})
}
