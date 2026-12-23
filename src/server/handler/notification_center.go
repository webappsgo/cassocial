package handler

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type notificationCenterPageData struct {
	BaseTemplateData
	Notifications []store.WebNotification
	CenterURL     string
	ReadAllURL    string
}

func (rt *Router) notificationOwner(w http.ResponseWriter, r *http.Request, admin bool) (string, bool) {
	ownerID, ok := server.GetUserIDFromContext(r.Context())
	role, roleOK := r.Context().Value(server.ContextKeyRole).(string)
	if !ok || !roleOK || (admin && role != "admin") || (!admin && role != "user") {
		http.Error(w, rt.i18n.Translate("errors.authentication_required", rt.i18n.DetectLanguage(r)), http.StatusUnauthorized)
		return "", false
	}
	if admin {
		username, usernameOK := server.GetUsernameFromContext(r.Context())
		if !usernameOK || username != r.PathValue("admin_username") {
			http.NotFound(w, r)
			return "", false
		}
	}
	return ownerID, true
}

func (rt *Router) serveAdminNotificationCenter(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, true)
	if !ok {
		return
	}
	items, err := rt.db.ListAdminNotifications(ownerID, false, 100)
	if err != nil {
		http.Error(w, rt.i18n.Translate("errors.notifications_load", rt.i18n.DetectLanguage(r)), http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("notifications.center.title")
	base.ActiveNav = "notification-center"
	centerURL := r.URL.Path
	renderTemplate(w, "admin_notification_center", notificationCenterPageData{
		BaseTemplateData: base,
		Notifications:    items,
		CenterURL:        centerURL,
		ReadAllURL:       centerURL + "/read-all",
	})
}

func (rt *Router) serveUserNotificationCenter(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, false)
	if !ok {
		return
	}
	items, err := rt.db.ListUserNotifications(ownerID, false, 100)
	if err != nil {
		http.Error(w, rt.i18n.Translate("errors.notifications_load", rt.i18n.DetectLanguage(r)), http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("notifications.center.title")
	renderTemplate(w, "notification_center", notificationCenterPageData{
		BaseTemplateData: base,
		Notifications:    items,
		CenterURL:        "/users/notifications",
		ReadAllURL:       "/users/notifications/read-all",
	})
}

func (rt *Router) listAdminNotificationHistory(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, true)
	if !ok {
		return
	}
	unread, err := config.ParseBool(r.URL.Query().Get("unread"), false)
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", rt.i18n.Translate("errors.form_invalid", rt.i18n.DetectLanguage(r)))
		return
	}
	items, err := rt.db.ListAdminNotifications(ownerID, unread, 100)
	if err != nil {
		respondError(w, http.StatusInternalServerError, rt.i18n.Translate("errors.notifications_load", rt.i18n.DetectLanguage(r)))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": items}})
}

func (rt *Router) listUserNotificationHistory(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, false)
	if !ok {
		return
	}
	unread, err := config.ParseBool(r.URL.Query().Get("unread"), false)
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", rt.i18n.Translate("errors.form_invalid", rt.i18n.DetectLanguage(r)))
		return
	}
	items, err := rt.db.ListUserNotifications(ownerID, unread, 100)
	if err != nil {
		respondError(w, http.StatusInternalServerError, rt.i18n.Translate("errors.notifications_load", rt.i18n.DetectLanguage(r)))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": items}})
}

func (rt *Router) markAdminNotificationRead(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, true)
	if !ok {
		return
	}
	if err := rt.db.MarkAdminNotificationRead(ownerID, r.PathValue("id")); err != nil {
		respondError(w, http.StatusInternalServerError, rt.i18n.Translate("errors.notifications_update", rt.i18n.DetectLanguage(r)))
		return
	}
	rt.finishNotificationMutation(w, r, true)
}

func (rt *Router) markUserNotificationRead(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, false)
	if !ok {
		return
	}
	if err := rt.db.MarkUserNotificationRead(ownerID, r.PathValue("id")); err != nil {
		respondError(w, http.StatusInternalServerError, rt.i18n.Translate("errors.notifications_update", rt.i18n.DetectLanguage(r)))
		return
	}
	rt.finishNotificationMutation(w, r, false)
}

func (rt *Router) markAllAdminNotificationsRead(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, true)
	if !ok {
		return
	}
	if err := rt.db.MarkAllAdminNotificationsRead(ownerID); err != nil {
		respondError(w, http.StatusInternalServerError, rt.i18n.Translate("errors.notifications_update", rt.i18n.DetectLanguage(r)))
		return
	}
	rt.finishNotificationMutation(w, r, true)
}

func (rt *Router) markAllUserNotificationsRead(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := rt.notificationOwner(w, r, false)
	if !ok {
		return
	}
	if err := rt.db.MarkAllUserNotificationsRead(ownerID); err != nil {
		respondError(w, http.StatusInternalServerError, rt.i18n.Translate("errors.notifications_update", rt.i18n.DetectLanguage(r)))
		return
	}
	rt.finishNotificationMutation(w, r, false)
}

func (rt *Router) finishNotificationMutation(w http.ResponseWriter, r *http.Request, admin bool) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.FormValue("csrf_token") != "" {
		redirect := r.FormValue("redirect")
		redirect = validGuestRedirect(redirect)
		if redirect == "" {
			redirect = "/users/notifications"
			if admin {
				adminPath := routeSegment(rt.cfg.Server.AdminPath, "administration")
				username := url.PathEscape(r.PathValue("admin_username"))
				redirect = "/server/" + adminPath + "/" + username + "/notifications"
			}
		}
		http.Redirect(w, r, redirect, http.StatusSeeOther)
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
