package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/cassocial/src/server/store"
)

type lockedAccountsPageData struct {
	BaseTemplateData
	Accounts []store.LockedAccount
}

func (rt *Router) listLockedAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := rt.db.ListLockedAccounts(rt.cfg.Server.Security.AccountLockout.PermanentLockAttempts)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not load locked accounts")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"accounts": accounts}})
}

func (rt *Router) unlockAccount(w http.ResponseWriter, r *http.Request) {
	kind, id, err := parseLockedAccountPath(r.PathValue("kind"), r.PathValue("id"))
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "INVALID_ACCOUNT", "Account kind or ID is invalid")
		return
	}
	if err := rt.db.ResetAccountLoginLockout(r.Context(), kind, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			respondAPIError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", "Account not found")
			return
		}
		respondError(w, http.StatusInternalServerError, "Could not unlock account")
		return
	}
	rt.logAccountUnlock(kind, id, r)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) serveAdminLockedAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := rt.db.ListLockedAccounts(rt.cfg.Server.Security.AccountLockout.PermanentLockAttempts)
	if err != nil {
		http.Error(w, "Could not load locked accounts", http.StatusInternalServerError)
		return
	}
	data := lockedAccountsPageData{BaseTemplateData: newBaseData(rt, r), Accounts: accounts}
	data.MetaTitle = data.T("admin.locked_accounts.title")
	data.ActiveNav = "security/locked-accounts"
	renderTemplate(w, "admin_locked_accounts", data)
}

func (rt *Router) unlockAdminAccount(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	kind, id, err := parseLockedAccountPath(r.PathValue("kind"), r.PathValue("id"))
	if err != nil {
		http.Error(w, "Invalid account", http.StatusBadRequest)
		return
	}
	if err := rt.db.ResetAccountLoginLockout(r.Context(), kind, id); err != nil {
		http.Error(w, "Could not unlock account", http.StatusInternalServerError)
		return
	}
	rt.logAccountUnlock(kind, id, r)
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/security/locked-accounts", http.StatusSeeOther)
}

func parseLockedAccountPath(kind, rawID string) (string, string, error) {
	if kind != "user" && kind != "admin" {
		return "", "", errors.New("account kind must be user or admin")
	}
	if rawID == "" || strings.TrimSpace(rawID) != rawID {
		return "", "", errors.New("account ID must be a positive decimal integer")
	}
	for _, char := range rawID {
		if char < '0' || char > '9' {
			return "", "", errors.New("account ID must be a positive decimal integer")
		}
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 {
		return "", "", errors.New("account ID must be a positive decimal integer")
	}
	return kind, strconv.FormatInt(id, 10), nil
}

func (rt *Router) logAccountUnlock(kind, id string, r *http.Request) {
	if rt.logger != nil {
		rt.logger.LogSecurity("security.account_unlocked", "Account login lockout cleared by administrator", kind+":"+id, map[string]any{"account_kind": kind, "account_id": id, "unlocked_by": ipBlockActor(r)})
	}
}
