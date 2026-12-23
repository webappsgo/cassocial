package handler

import (
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userConsentsPageData struct {
	BaseTemplateData
	Snapshot *store.UserConsentSnapshot
	Error    string
	Saved    bool
}

func (rt *Router) serveUserConsentsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	snapshot, err := rt.db.GetUserConsents(userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data := userConsentsPageData{BaseTemplateData: newBaseData(rt, r), Snapshot: snapshot, Saved: r.URL.Query().Get("saved") == "1"}
	data.MetaTitle = data.T("users.consents.title")
	renderTemplate(w, "user_consents", data)
}

func (rt *Router) saveUserConsentsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	for field := range r.PostForm {
		if field != "csrf_token" && field != "consent_preferences" && field != "consent_analytics" {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
	}
	values := make(map[string]bool, 2)
	for field, category := range map[string]string{"consent_preferences": "preferences", "consent_analytics": "analytics"} {
		entries := r.PostForm[field]
		if len(entries) == 0 {
			values[category] = false
			continue
		}
		if len(entries) != 1 || entries[0] != "true" {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		values[category] = true
	}
	policyVersion := rt.cfg.Server.Privacy.Consent.Policy.Version
	if err := rt.db.AppendUserConsents(r.Context(), userID, policyVersion, "account_update", values, time.Now().UTC()); err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	rt.logUserConsentUpdateFrom(userID, policyVersion, "account_update", "web", values)
	http.Redirect(w, r, "/users/consents?saved=1", http.StatusSeeOther)
}
