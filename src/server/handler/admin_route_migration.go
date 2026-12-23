package handler

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strconv"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func migrateAdminSectionUsernameConflicts(db *store.DB) error {
	admins, err := db.ListServerAdmins()
	if err != nil {
		return fmt.Errorf("list server admins: %w", err)
	}
	usedNames := make(map[string]struct{}, len(admins))
	for _, admin := range admins {
		usedNames[normalizeAdminSectionName(admin.Username)] = struct{}{}
	}
	for _, admin := range admins {
		if !isAdminSectionUsername(admin.Username) {
			continue
		}
		base := normalizeAdminSectionName(admin.Username)
		for suffix := 1; ; suffix++ {
			candidate := base + strconv.Itoa(suffix)
			if server.IsReservedName(candidate) || isAdminSectionUsername(candidate) {
				continue
			}
			if _, exists := usedNames[normalizeAdminSectionName(candidate)]; exists {
				continue
			}
			if _, err := db.GetServerAdminByUsername(candidate); err == nil {
				continue
			} else if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check replacement admin username: %w", err)
			}
			renamed, err := renameAdminAndSessions(db, admin.ID, admin.Username, candidate)
			if err != nil {
				return err
			}
			if !renamed {
				current, err := db.GetServerAdminByID(admin.ID)
				if err != nil {
					return fmt.Errorf("reload server admin after concurrent username migration: %w", err)
				}
				delete(usedNames, normalizeAdminSectionName(admin.Username))
				usedNames[normalizeAdminSectionName(current.Username)] = struct{}{}
				break
			}
			delete(usedNames, normalizeAdminSectionName(admin.Username))
			usedNames[normalizeAdminSectionName(candidate)] = struct{}{}
			log.Printf("admin route migration renamed reserved username %q to %q", admin.Username, candidate)
			break
		}
	}
	return nil
}

func renameAdminAndSessions(db *store.DB, adminID, oldName, newName string) (bool, error) {
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	renamed, err := db.RenameServerAdminUsername(adminID, oldName, newName)
	if err != nil {
		return false, fmt.Errorf("rename server admin %q: %w", oldName, err)
	}
	if !renamed {
		return false, nil
	}
	if _, err := db.ExecR("UPDATE admin_sessions SET username = ? WHERE admin_id = ?", newName, accountID); err != nil {
		_, rollbackErr := db.ExecR("UPDATE admins SET username = ? WHERE id = ? AND username = ?", oldName, accountID, newName)
		if rollbackErr != nil {
			return false, fmt.Errorf("update admin sessions for %q: %w (restore admin name: %v)", oldName, err, rollbackErr)
		}
		return false, fmt.Errorf("update admin sessions for %q: %w", oldName, err)
	}
	return true, nil
}
