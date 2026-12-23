package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminTokensPageData struct {
	BaseTemplateData
	Tokens       []store.UserAPIToken
	CreatedToken string
}

func (rt *Router) serveAdminTokens(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	data, ok := rt.adminTokensPageData(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("revoked") == "1" {
		data.FlashSuccess = data.T("admin.tokens.revoked")
	}
	renderTemplate(w, "admin_tokens", data)
}

func (rt *Router) adminTokensPageData(w http.ResponseWriter, r *http.Request) (adminTokensPageData, bool) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.tokens.title")
	base.ActiveNav = "security/tokens"
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return adminTokensPageData{}, false
	}
	tokens, err := rt.db.ListAdminAPITokens(adminID)
	if err != nil {
		http.Error(w, "Could not load API tokens", http.StatusInternalServerError)
		return adminTokensPageData{}, false
	}
	return adminTokensPageData{BaseTemplateData: base, Tokens: tokens}, true
}

func (rt *Router) createAdminToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	scope := r.FormValue("scope")
	if name == "" || len(name) > 100 || isReservedLoginAPITokenName(name) || (scope != "global" && scope != "read-write" && scope != "read") {
		rt.renderAdminTokensError(w, r, "admin.tokens.invalid")
		return
	}
	expiresAt, err := parseAdminTokenExpiry(r.FormValue("expires"), r.FormValue("expires_custom"))
	if err != nil {
		rt.renderAdminTokensError(w, r, "admin.tokens.invalid_expiry")
		return
	}
	rawToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		http.Error(w, "Could not generate API token", http.StatusInternalServerError)
		return
	}
	token := &store.UserAPIToken{Name: name, TokenPrefix: rawToken[:8], TokenLast4: rawToken[len(rawToken)-4:], Scope: scope, ExpiresAt: expiresAt, CreatedAt: time.Now().UTC()}
	if err := rt.db.CreateAdminAPIToken(token, server.HashToken(rawToken), adminID); err != nil {
		rt.renderAdminTokensError(w, r, "admin.tokens.create_failed")
		return
	}
	data, ok := rt.adminTokensPageData(w, r)
	if !ok {
		return
	}
	data.CreatedToken = rawToken
	data.FlashSuccess = data.T("admin.tokens.created_once")
	w.WriteHeader(http.StatusCreated)
	renderTemplate(w, "admin_tokens", data)
}

func (rt *Router) renderAdminTokensError(w http.ResponseWriter, r *http.Request, key string) {
	w.WriteHeader(http.StatusBadRequest)
	data, ok := rt.adminTokensPageData(w, r)
	if !ok {
		return
	}
	data.FlashError = data.T(key)
	renderTemplate(w, "admin_tokens", data)
}

func (rt *Router) rotateAdminToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	id, err := parseAPITokenID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	token, err := rt.rotateAdminAPIToken(adminID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data, ok := rt.adminTokensPageData(w, r)
	if !ok {
		return
	}
	data.CreatedToken = token
	data.FlashSuccess = data.T("admin.tokens.rotated_once")
	w.WriteHeader(http.StatusOK)
	renderTemplate(w, "admin_tokens", data)
}

func (rt *Router) revokeAdminToken(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	id, err := parseAPITokenID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	deleted, err := rt.db.DeleteAdminAPIToken(adminID, id)
	if err != nil {
		http.Error(w, "Could not revoke API token", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/security/tokens?revoked=1", http.StatusSeeOther)
}

func (rt *Router) listAdminTokensAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tokens, err := rt.db.ListAdminAPITokens(adminID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to list API tokens")
		return
	}
	data := make([]map[string]any, 0, len(tokens))
	for i := range tokens {
		data = append(data, adminTokenMetadata(&tokens[i]))
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (rt *Router) revokeAdminTokenAPI(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := parseAPITokenID(r.PathValue("id"))
	if err != nil {
		respondError(w, http.StatusNotFound, "API token not found")
		return
	}
	deleted, err := rt.db.DeleteAdminAPIToken(adminID, id)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to revoke API token")
		return
	}
	if !deleted {
		respondError(w, http.StatusNotFound, "API token not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) rotateAdminTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := parseAPITokenID(r.PathValue("id"))
	if err != nil {
		respondError(w, http.StatusNotFound, "API token not found")
		return
	}
	if _, err := rt.db.GetAdminAPIToken(adminID, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			respondError(w, http.StatusNotFound, "API token not found")
		} else {
			respondError(w, http.StatusInternalServerError, "unable to load API token")
		}
		return
	}
	rawToken, err := rt.rotateAdminAPIToken(adminID, id)
	if err != nil {
		if errors.Is(err, store.ErrAPITokenRevoked) || errors.Is(err, sql.ErrNoRows) {
			respondError(w, http.StatusNotFound, "API token not found")
		} else {
			respondError(w, http.StatusInternalServerError, "API token could not be rotated")
		}
		return
	}
	metadata, err := rt.db.GetAdminAPIToken(adminID, id)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load rotated API token")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": rawToken, "metadata": adminTokenMetadata(metadata)}})
}

func (rt *Router) rotateAdminAPIToken(adminID string, id int64) (string, error) {
	if _, err := rt.db.GetAdminAPIToken(adminID, id); err != nil {
		return "", err
	}
	rawToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		return "", err
	}
	rotated, err := rt.db.RotateAdminAPIToken(adminID, id, server.HashToken(rawToken), rawToken[:8], rawToken[len(rawToken)-4:])
	if err != nil {
		return "", err
	}
	if !rotated {
		return "", store.ErrAPITokenRevoked
	}
	return rawToken, nil
}

func parseAPITokenID(value string) (int64, error) {
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 {
		return 0, store.ErrAPITokenRevoked
	}
	return id, nil
}

func parseAdminTokenExpiry(value, customDate string) (*time.Time, error) {
	if value == "never" {
		return nil, nil
	}
	if value == "custom" {
		expires, err := time.Parse("2006-01-02", customDate)
		if err != nil {
			return nil, store.ErrAPITokenExpired
		}
		expires = expires.UTC()
		now := time.Now().UTC()
		if !expires.After(now) || expires.After(now.AddDate(1, 0, 0)) {
			return nil, store.ErrAPITokenExpired
		}
		return &expires, nil
	}
	durations := map[string]time.Duration{"7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "180d": 180 * 24 * time.Hour, "365d": 365 * 24 * time.Hour}
	duration, ok := durations[value]
	if !ok {
		return nil, store.ErrAPITokenExpired
	}
	expires := time.Now().UTC().Add(duration)
	return &expires, nil
}
