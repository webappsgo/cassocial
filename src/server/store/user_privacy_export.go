package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// userPrivacyExport is the stable format-1 document returned by the privacy worker.
type userPrivacyExport struct {
	Format        int                         `json:"format"`
	ExportedAt    time.Time                   `json:"exported_at"`
	Account       map[string]any              `json:"account"`
	Consent       map[string][]map[string]any `json:"consent_history"`
	Preferences   []map[string]any            `json:"account_preferences"`
	ProfileAssets []map[string]string         `json:"profile_assets"`
	Resources     map[string][]map[string]any `json:"resources"`
}

// BuildUserPrivacyExport returns the account's reviewed user-owned data
// inventory without credentials or personal data belonging to profile visitors.
func (db *DB) BuildUserPrivacyExport(userID string, exportedAt time.Time) ([]byte, error) {
	if userID == "" {
		return nil, fmt.Errorf("user ID is required")
	}
	userIDParam, err := db.privacyUserIDParam(userID)
	if err != nil {
		return nil, fmt.Errorf("resolve privacy export account ID: %w", err)
	}
	if exportedAt.IsZero() {
		exportedAt = time.Now().UTC()
	} else {
		exportedAt = exportedAt.UTC()
	}
	user := db.tableName("users")
	rows, err := db.QueryR(fmt.Sprintf(`SELECT id, username, email, email_verified, role, status, created_at, updated_at, last_login, source, external_id FROM %s WHERE id = ?`, user), userIDParam)
	if err != nil {
		return nil, fmt.Errorf("query privacy export account: %w", err)
	}
	accountRows, err := scanPrivacyRows(rows)
	_ = rows.Close()
	if err != nil {
		return nil, fmt.Errorf("read privacy export account: %w", err)
	}
	if len(accountRows) != 1 {
		return nil, fmt.Errorf("privacy export account is unavailable")
	}
	document := userPrivacyExport{
		Format:        1,
		ExportedAt:    exportedAt,
		Account:       accountRows[0],
		Consent:       make(map[string][]map[string]any),
		Preferences:   make([]map[string]any, 0),
		ProfileAssets: make([]map[string]string, 0),
		Resources:     make(map[string][]map[string]any),
	}
	for _, table := range userPrivacyOwnershipRegistry {
		if table.ExportGroup == "" {
			continue
		}
		if exists, err := db.tableColumnExists(table.Table, table.orderByColumn()); err != nil {
			return nil, fmt.Errorf("inspect privacy export table %s: %w", table.Table, err)
		} else if !exists {
			continue
		}
		condition, args, err := privacyExportSelection(db, table, userID, userIDParam)
		if err != nil {
			return nil, fmt.Errorf("build privacy export selection for %s: %w", table.Table, err)
		}
		tableName := db.tableName(table.Table)
		query := fmt.Sprintf(`SELECT * FROM %s WHERE %s ORDER BY %s`, tableName, condition, table.ExportOrderBy)
		rows, err := db.QueryR(query, args...)
		if err != nil {
			return nil, fmt.Errorf("query privacy export table %s: %w", table.Table, err)
		}
		values, err := scanPrivacyRows(rows)
		closeErr := rows.Close()
		if err != nil {
			return nil, fmt.Errorf("read privacy export table %s: %w", table.Table, err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close privacy export table %s: %w", table.Table, closeErr)
		}
		for _, value := range values {
			redactPrivacyFields(value)
			if table.Table == "api_webhooks" {
				delete(value, "url")
			}
		}
		switch table.ExportGroup {
		case "account_preferences":
			document.Preferences = append(document.Preferences, values...)
		case "consent_history":
			document.Consent[table.Table] = values
		default:
			document.Resources[table.ExportGroup] = values
		}
		if table.Table == "profiles" {
			for _, profile := range values {
				for _, field := range []string{"avatar_url", "header_image_url", "og_image_url"} {
					if url, ok := profile[field].(string); ok && url != "" {
						document.ProfileAssets = append(document.ProfileAssets, map[string]string{"profile_id": fmt.Sprint(profile["id"]), "field": field, "url": url})
					}
				}
			}
		}
	}
	return json.Marshal(document)
}

func privacyExportSelection(db *DB, table privacyOwnershipEntry, rawUserID string, userID any) (string, []any, error) {
	if table.ExportOrderBy == "" {
		return "", nil, fmt.Errorf("table %s has no export ordering", table.Table)
	}
	switch table.OwnerKind {
	case privacyOwnerUser:
		return "user_id = ?", []any{userID}, nil
	case privacyOwnerProfile:
		return `profile_id IN (SELECT id FROM profiles WHERE user_id = ?)`, []any{userID}, nil
	case privacyOwnerLink:
		return `link_id IN (SELECT id FROM links WHERE profile_id IN (SELECT id FROM profiles WHERE user_id = ?))`, []any{userID}, nil
	case privacyOwnerDomain:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return "", nil, err
		}
		return `owner_type = 'user' AND owner_id = ?`, []any{ownerID}, nil
	default:
		return "", nil, fmt.Errorf("owner kind %q cannot be exported", table.OwnerKind)
	}
}

func (table privacyOwnershipEntry) orderByColumn() string {
	return strings.TrimSpace(strings.Split(table.ExportOrderBy, ",")[0])
}

func scanPrivacyRows(rows interface {
	Columns() ([]string, error)
	Next() bool
	Scan(...any) error
	Err() error
}) ([]map[string]any, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := make([]map[string]any, 0)
	for rows.Next() {
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		item := make(map[string]any, len(columns))
		for index, column := range columns {
			if privacyExportFieldAllowed(column) {
				if bytes, ok := values[index].([]byte); ok {
					item[column] = string(bytes)
				} else {
					item[column] = values[index]
				}
			}
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func redactPrivacyFields(value map[string]any) {
	for name := range value {
		if !privacyExportFieldAllowed(name) {
			delete(value, name)
		}
	}
}

func privacyExportFieldAllowed(name string) bool {
	name = strings.ToLower(name)
	for _, fragment := range []string{"password", "secret", "token", "credential", "private_key", "recovery", "challenge", "capability", "binding", "hash", "file_path", "viewer_ip", "clicker_ip", "user_agent", "session_id", "referrer", "reporter_email", "moderator_notes", "verification_data", "verified_by", "ip_address"} {
		if strings.Contains(name, fragment) {
			return false
		}
	}
	return true
}
