package handler

import (
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userSessionAPIItem struct {
	SessionID  string    `json:"session_id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	Source     string    `json:"source"`
	Current    bool      `json:"current"`
}

type userSessionAPIPagination struct {
	Page  int `json:"page"`
	Limit int `json:"limit"`
	Total int `json:"total"`
	Pages int `json:"pages"`
}

type userSessionAPIList struct {
	OK         bool                     `json:"ok"`
	Data       []userSessionAPIItem     `json:"data"`
	Pagination userSessionAPIPagination `json:"pagination"`
}

func (rt *Router) listUserSessionsAPI(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	page, limit := 1, 250
	if raw := r.URL.Query().Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "page must be a positive integer")
			return
		}
		page = parsed
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 250 {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "limit must be between 1 and 250")
			return
		}
		limit = parsed
	}
	if page-1 > int(^uint(0)>>1)/limit {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "page is out of range")
		return
	}
	sessions, err := rt.db.ListWebSessions(userID, "user")
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not list sessions")
		return
	}
	now := time.Now().UTC()
	active := make([]*store.WebSession, 0, len(sessions))
	for _, session := range sessions {
		if session.ExpiresAt.After(now) {
			active = append(active, session)
		}
	}
	sort.SliceStable(active, func(i, j int) bool {
		return active[i].LastActivity.After(active[j].LastActivity)
	})
	total := len(active)
	pages := (total + limit - 1) / limit
	if page > pages && (pages > 0 || page > 1) {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "page is out of range")
		return
	}
	start := (page - 1) * limit
	end := min(start+limit, total)
	items := make([]userSessionAPIItem, 0, max(0, end-start))
	currentToken := ""
	if cookie, err := r.Cookie("user_session"); err == nil {
		currentToken = cookie.Value
	}
	for _, session := range active[start:end] {
		source := session.Source
		if source == "" {
			source = "local"
		}
		items = append(items, userSessionAPIItem{
			SessionID: session.ID, CreatedAt: session.CreatedAt.UTC(), LastSeenAt: session.LastActivity.UTC(),
			IP: session.IPAddress, UserAgent: session.UserAgent, Source: source,
			Current: session.MatchesCookieToken(currentToken),
		})
	}
	respondJSON(w, http.StatusOK, userSessionAPIList{OK: true, Data: items, Pagination: userSessionAPIPagination{Page: page, Limit: limit, Total: total, Pages: pages}})
}

func (rt *Router) revokeUserSessionAPI(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	sessionID := r.PathValue("session_id")
	session, err := rt.db.GetWebSessionByID(sessionID, "user")
	if err != nil || session.SubjectID != userID || !session.ExpiresAt.After(time.Now()) {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "session not found")
		return
	}
	if err := rt.db.DeleteWebSession(sessionID, "user"); err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not revoke session")
		return
	}
	if cookie, err := r.Cookie("user_session"); err == nil && session.MatchesCookieToken(cookie.Value) {
		http.SetCookie(w, expiredSessionCookie("user_session", r))
	}
	w.WriteHeader(http.StatusNoContent)
}
