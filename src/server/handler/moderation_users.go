package handler

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

type moderationUserRecord struct {
	ID                 string                 `json:"id"`
	Username           string                 `json:"username"`
	MaskedEmail        string                 `json:"email"`
	Name               string                 `json:"name"`
	AvatarURL          string                 `json:"avatar_url"`
	Bio                string                 `json:"bio"`
	Role               string                 `json:"role"`
	Status             string                 `json:"status"`
	CreatedAt          time.Time              `json:"created_at"`
	EmailVerified      bool                   `json:"email_verified"`
	TwoFactorEnabled   bool                   `json:"two_factor_enabled"`
	ActiveSessionCount int                    `json:"active_session_count"`
	LoginHistory       []moderationLoginEvent `json:"login_history"`
	APIUsage           []moderationAPIUsage   `json:"api_usage"`
	PurgeAfter         time.Time              `json:"purge_after,omitempty"`
	email              string
	dbStatus           string
	deletedAt          bool
}

type moderationLoginEvent struct {
	At     time.Time `json:"at"`
	Result string    `json:"result"`
}

type moderationAPIUsage struct {
	Date         time.Time `json:"date"`
	RequestCount int64     `json:"request_count"`
}

type moderationUserListData struct {
	BaseTemplateData
	Users        []moderationUserRecord
	Search       string
	StatusFilter string
	NextCursor   string
	Limit        string
}

type moderationUserDetailData struct {
	BaseTemplateData
	User               moderationUserRecord
	Roles              []store.ServerRole
	OwnedOrganizations []moderationOwnedOrganization
	PurgeAfter         time.Time
}

type moderationOwnedOrganization struct {
	Slug string
}

func moderationUserStatus(status string, enabled, verified, pendingActivation, deleted bool) string {
	switch {
	case deleted:
		return "deleted"
	case !enabled || status == "suspended":
		return "disabled"
	case !verified || pendingActivation || status == "pending":
		return "pending_verification"
	default:
		return "active"
	}
}

func maskModerationEmail(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "•••"
	}
	localRunes := []rune(parts[0])
	domainRunes := []rune(parts[1])
	local := string(localRunes[0]) + "***"
	if len(localRunes) > 1 {
		local += string(localRunes[len(localRunes)-1])
	}
	domain := strings.Split(string(domainRunes), ".")
	if len(domain) < 2 || domain[0] == "" {
		return local + "@***"
	}
	maskedDomain := string([]rune(domain[0])[0]) + "***"
	for _, suffix := range domain[1:] {
		maskedDomain += "." + suffix
	}
	return local + "@" + maskedDomain
}

func (rt *Router) moderationUserFromID(id string) (moderationUserRecord, error) {
	var user moderationUserRecord
	accountID, err := accountIDJSON(rt.db, "user", id)
	if err != nil {
		return user, err
	}
	var enabled, verified bool
	var accountStatus string
	var deletedAt, purgeAfter sql.NullTime
	err = rt.db.QueryRowR(`SELECT id, username, COALESCE(email, ''), COALESCE(display_name, ''), COALESCE(avatar_url, ''), COALESCE(bio, ''), role, status, created_at, email_verified, enabled, account_status, moderation_deleted_at, moderation_purge_after FROM users WHERE id = ?`, accountID).Scan(
		&user.ID, &user.Username, &user.email, &user.Name, &user.AvatarURL, &user.Bio, &user.Role, &user.dbStatus, &user.CreatedAt, &verified, &enabled, &accountStatus, &deletedAt, &purgeAfter,
	)
	if err != nil {
		return moderationUserRecord{}, err
	}
	user.TwoFactorEnabled, err = rt.db.HasActiveMFA("user", user.ID)
	if err != nil {
		return moderationUserRecord{}, err
	}
	user.MaskedEmail = maskModerationEmail(user.email)
	user.EmailVerified = verified
	user.Status = moderationUserStatus(user.dbStatus, enabled, verified, accountStatus == "pending_activation", deletedAt.Valid)
	user.deletedAt = deletedAt.Valid
	if purgeAfter.Valid {
		user.PurgeAfter = purgeAfter.Time
	}
	sessions, err := rt.db.ListWebSessions(user.ID, "user")
	if err != nil {
		return moderationUserRecord{}, err
	}
	now := time.Now().UTC()
	for _, session := range sessions {
		if session.ExpiresAt.After(now) {
			user.ActiveSessionCount++
		}
	}
	loginEvents, err := rt.db.ListUserLoginActivity(user.ID, 20)
	if err != nil {
		return moderationUserRecord{}, err
	}
	for _, event := range loginEvents {
		user.LoginHistory = append(user.LoginHistory, moderationLoginEvent{At: event.OccurredAt, Result: event.Result})
	}
	usage, err := rt.db.ListUserAPIUsage(user.ID, 30)
	if err != nil {
		return moderationUserRecord{}, err
	}
	for _, day := range usage {
		user.APIUsage = append(user.APIUsage, moderationAPIUsage{Date: day.Date, RequestCount: day.RequestCount})
	}
	return user, nil
}

func (rt *Router) serveModerationUsers(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 128 {
		http.Error(w, "Search query is too long", http.StatusBadRequest)
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "active" && status != "disabled" && status != "pending_verification" && status != "deleted" {
		http.Error(w, "Invalid status filter", http.StatusBadRequest)
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			http.Error(w, "Invalid page size", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	users, next, err := rt.listModerationUsers(query, status, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.moderation.users.title")
	base.ActiveNav = "users"
	switch r.URL.Query().Get("saved") {
	case "disable", "enable", "delete", "password-reset", "role", "sessions/revoke":
		base.FlashSuccess = base.T("admin.moderation.result." + strings.ReplaceAll(r.URL.Query().Get("saved"), "/", "_"))
	}
	page := moderationUserListData{BaseTemplateData: base, Users: users, Search: query, StatusFilter: status, NextCursor: next, Limit: strconv.Itoa(limit)}
	renderTemplate(w, "admin_moderation_users", page)
}

func (rt *Router) listModerationUsers(query, status, cursor string, limit int) ([]moderationUserRecord, string, error) {
	offset := 0
	if cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, "", errors.New("invalid cursor")
		}
		offset, err = strconv.Atoi(string(decoded))
		if err != nil || offset < 0 || offset > 1000000 {
			return nil, "", errors.New("invalid cursor")
		}
	}
	rows, err := rt.db.QueryR(`SELECT id, username, COALESCE(email, ''), role, status, created_at, email_verified, enabled, account_status, moderation_deleted_at FROM users WHERE LOWER(username) LIKE LOWER(?) AND (? = '' OR CASE WHEN moderation_deleted_at IS NOT NULL THEN 'deleted' WHEN enabled = FALSE OR status = 'suspended' THEN 'disabled' WHEN email_verified = FALSE OR account_status = 'pending_activation' OR status = 'pending' THEN 'pending_verification' ELSE 'active' END = ?) ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, query+"%", status, status, limit+1, offset)
	if err != nil {
		return nil, "", err
	}
	users := make([]moderationUserRecord, 0, limit+1)
	for rows.Next() {
		var user moderationUserRecord
		var email string
		var verified, enabled bool
		var accountStatus string
		var deletedAt sql.NullTime
		if err := rows.Scan(&user.ID, &user.Username, &email, &user.Role, &user.dbStatus, &user.CreatedAt, &verified, &enabled, &accountStatus, &deletedAt); err != nil {
			_ = rows.Close()
			return nil, "", err
		}
		user.MaskedEmail = maskModerationEmail(email)
		user.Status = moderationUserStatus(user.dbStatus, enabled, verified, accountStatus == "pending_activation", deletedAt.Valid)
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, "", err
	}
	if err := rows.Close(); err != nil {
		return nil, "", err
	}
	if len(users) <= limit {
		return users, "", nil
	}
	users = users[:limit]
	return users, base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + limit))), nil
}

func (rt *Router) getModerationUsersAPI(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 128 {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "search query is too long")
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "active" && status != "disabled" && status != "pending_verification" && status != "deleted" {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "invalid status filter")
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	users, nextCursor, err := rt.listModerationUsers(query, status, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "INVALID_CURSOR", err.Error())
		return
	}
	var next any
	if nextCursor != "" {
		next = nextCursor
	}
	items := make([]map[string]any, 0, len(users))
	for _, user := range users {
		item, err := accountRecordJSON(rt.db, "user", user.ID, user)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to encode user ID")
			return
		}
		items = append(items, item)
	}
	respondJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
}

func (rt *Router) serveModerationUser(w http.ResponseWriter, r *http.Request) {
	user, err := rt.moderationUserFromID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.moderation.user.title") + ": " + user.Username
	base.ActiveNav = "users"
	if saved := r.URL.Query().Get("saved"); saved != "" {
		base.FlashSuccess = base.T("admin.moderation.result." + strings.ReplaceAll(saved, "/", "_"))
	}
	if failure := r.URL.Query().Get("error"); failure != "" {
		base.FlashError = base.T("admin.moderation.error." + failure)
	}
	roles, err := rt.db.ListServerRoles()
	if err != nil {
		http.Error(w, "Could not load roles", http.StatusInternalServerError)
		return
	}
	ownedSlugs, err := rt.db.UserOwnedOrganizationSlugs(user.ID)
	if err != nil {
		http.Error(w, "Could not check organization ownership", http.StatusInternalServerError)
		return
	}
	owned := make([]moderationOwnedOrganization, 0, len(ownedSlugs))
	for _, slug := range ownedSlugs {
		owned = append(owned, moderationOwnedOrganization{Slug: slug})
	}
	page := moderationUserDetailData{BaseTemplateData: base, User: user, Roles: roles, OwnedOrganizations: owned, PurgeAfter: user.PurgeAfter}
	renderTemplate(w, "admin_moderation_user", page)
}

func (rt *Router) getModerationUserAPI(w http.ResponseWriter, r *http.Request) {
	user, err := rt.moderationUserFromID(r.PathValue("id"))
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}
	response, err := accountRecordJSON(rt.db, "user", user.ID, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to encode user ID")
		return
	}
	respondJSON(w, http.StatusOK, response)
}

func (rt *Router) moderateUser(w http.ResponseWriter, r *http.Request, action string) {
	if moderationAPIRequest(r) && (action == "disable" || action == "enable" || action == "sessions/revoke") && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "this action does not accept a request body")
		return
	}
	id := r.PathValue("id")
	user, err := rt.moderationUserFromID(id)
	if err != nil {
		rt.moderationFailure(w, r, action, http.StatusNotFound, "not_found")
		return
	}
	if user.deletedAt && action != "sessions/revoke" {
		rt.moderationFailure(w, r, action, http.StatusConflict, "deleted")
		return
	}
	now := time.Now().UTC()
	switch action {
	case "disable":
		_, err = rt.db.SetModeratedUserState(id, model.StatusSuspended, false, nil, nil, now)
	case "enable":
		if user.deletedAt {
			rt.moderationFailure(w, r, action, http.StatusConflict, "deleted")
			return
		}
		status := model.StatusActive
		if !user.EmailVerified {
			status = model.StatusPending
		}
		_, err = rt.db.SetModeratedUserState(id, status, true, nil, nil, now)
	case "sessions/revoke":
		count, revokeErr := rt.db.RevokeModeratedUserSessions(id, now)
		err = revokeErr
		if err == nil {
			rt.auditModeration(r, id, "user.sessions_revoked", map[string]any{"count": count})
			if moderationAPIRequest(r) {
				respondJSON(w, http.StatusOK, map[string]any{"revoked": count})
				return
			}
			http.Redirect(w, r, rt.moderationUserURL(id)+"?saved=sessions", http.StatusSeeOther)
			return
		}
	case "role":
		role := ""
		if moderationAPIRequest(r) {
			var request struct {
				Role string `json:"role"`
			}
			if err = decodeRequest(r, &request); err == nil {
				role = request.Role
			}
		} else if err = r.ParseForm(); err == nil {
			role = r.FormValue("role")
		}
		if err != nil {
			rt.moderationFailure(w, r, action, http.StatusUnprocessableEntity, "invalid")
			return
		}
		if err == nil {
			role = strings.TrimSpace(role)
			roleID, roleErr := rt.db.ServerRoleID(role)
			if roleErr != nil {
				err = store.ErrRoleNotFound
			} else {
				_, err = rt.db.ExecR(`UPDATE users SET role = ?, role_id = ?, updated_at = ? WHERE id = ? AND moderation_deleted_at IS NULL`, role, roleID, rt.db.BindTime(now), id)
			}
		}
		if errors.Is(err, store.ErrRoleNotFound) {
			rt.moderationFailure(w, r, action, http.StatusUnprocessableEntity, "invalid")
			return
		}
		if err == nil {
			rt.auditModeration(r, id, "user.role_changed", map[string]any{"old_role": user.Role, "new_role": role})
		}
		if err == nil {
			accountID, idErr := accountIDJSON(rt.db, "user", id)
			if idErr != nil {
				rt.moderationFailure(w, r, action, http.StatusInternalServerError, "failed")
				return
			}
			rt.moderationSuccess(w, r, action, map[string]any{"id": accountID, "role": role})
			return
		}
	case "password-reset":
		var request struct {
			Reason string `json:"reason"`
		}
		if moderationAPIRequest(r) {
			err = decodeRequest(r, &request)
		} else if err = r.ParseForm(); err == nil {
			request.Reason = r.FormValue("reason")
		}
		if err != nil {
			rt.moderationFailure(w, r, action, http.StatusUnprocessableEntity, "invalid")
			return
		}
		request.Reason = strings.TrimSpace(request.Reason)
		if err == nil && (len(request.Reason) < 10 || len(request.Reason) > 500) {
			rt.moderationFailure(w, r, action, http.StatusUnprocessableEntity, "invalid")
			return
		}
		if err == nil && !user.EmailVerified {
			rt.moderationFailure(w, r, action, http.StatusConflict, "email_unverified")
			return
		}
		if err == nil && (rt.authHandlers == nil || rt.authHandlers.mailer == nil || !rt.authHandlers.mailer.IsEnabled()) {
			err = errors.New("email delivery unavailable")
		}
		if err == nil {
			resetURL := rt.authHandlers.requestPublicURL(r, rt.authHandlers.authBase()+"/password/reset")
			if resetURL == "" {
				err = errors.New("safe reset URL is unavailable")
			} else {
				var token string
				token, err = rt.authHandlers.auth.RequestPasswordReset(user.email)
				if err == nil && token != "" {
					link := resetURL + "/" + url.PathEscape(token)
					err = rt.authHandlers.mailer.SendAdminPasswordResetWithTTL(user.email, user.Username, link, rt.authHandlers.auth.PasswordResetTTL())
				}
				if err == nil && token == "" {
					err = errors.New("reset token was not created")
				}
			}
		}
		if err == nil {
			rt.auditModeration(r, id, "user.password_reset_sent", map[string]any{"reason": request.Reason})
			rt.moderationSuccess(w, r, action, map[string]any{"sent": true})
			return
		}
	case "delete":
		var request struct {
			Confirm  bool   `json:"confirm"`
			Username string `json:"username"`
			Reason   string `json:"reason"`
		}
		if moderationAPIRequest(r) {
			err = decodeRequest(r, &request)
		} else if err = r.ParseForm(); err == nil {
			request.Confirm = r.FormValue("confirm") == user.Username
			request.Username = r.FormValue("confirm")
			request.Reason = r.FormValue("reason")
		}
		request.Reason = strings.TrimSpace(request.Reason)
		if err != nil || !request.Confirm || request.Username != user.Username || len(request.Reason) < 10 || len(request.Reason) > 500 {
			rt.moderationFailure(w, r, action, http.StatusUnprocessableEntity, "invalid")
			return
		}
		if user.deletedAt {
			rt.moderationFailure(w, r, action, http.StatusConflict, "deleted")
			return
		}
		purgeAfter := now.Add(30 * 24 * time.Hour)
		owned, _, deleteErr := rt.db.DeleteModeratedUser(id, now, purgeAfter)
		if errors.Is(deleteErr, store.ErrUserOwnsOrganizations) {
			if moderationAPIRequest(r) {
				respondJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "ORG_OWNERSHIP_TRANSFER_REQUIRED", "message": "transfer or delete owned organizations before deleting this user", "organizations": owned})
				return
			}
			base := newBaseData(rt, r)
			base.FlashError = base.T("admin.moderation.user.ownership_blocked_description")
			page := moderationUserDetailData{BaseTemplateData: base, User: user, OwnedOrganizations: make([]moderationOwnedOrganization, 0, len(owned))}
			page.Roles, _ = rt.db.ListServerRoles()
			for _, slug := range owned {
				page.OwnedOrganizations = append(page.OwnedOrganizations, moderationOwnedOrganization{Slug: slug})
			}
			renderTemplate(w, "admin_moderation_user", page)
			return
		}
		err = deleteErr
		if err == nil {
			rt.auditModeration(r, id, "user.deleted", map[string]any{"reason": request.Reason, "purge_after": purgeAfter.Format(time.RFC3339)})
			accountID, idErr := accountIDJSON(rt.db, "user", id)
			if idErr != nil {
				rt.moderationFailure(w, r, action, http.StatusInternalServerError, "failed")
				return
			}
			rt.moderationSuccess(w, r, action, map[string]any{"id": accountID, "status": "deleted", "purge_after": purgeAfter})
			return
		}
	}
	if err != nil {
		rt.moderationFailure(w, r, action, http.StatusInternalServerError, "failed")
		return
	}
	event := map[string]string{"disable": "user.disabled", "enable": "user.enabled"}[action]
	rt.auditModeration(r, id, event, map[string]any{"status": map[string]string{"disable": "disabled", "enable": userStatusAfterEnable(user)}[action]})
	accountID, idErr := accountIDJSON(rt.db, "user", id)
	if idErr != nil {
		rt.moderationFailure(w, r, action, http.StatusInternalServerError, "failed")
		return
	}
	rt.moderationSuccess(w, r, action, map[string]any{"id": accountID, "status": map[string]string{"disable": "disabled", "enable": userStatusAfterEnable(user)}[action]})
}

func userStatusAfterEnable(user moderationUserRecord) string {
	if user.EmailVerified {
		return "active"
	}
	return "pending_verification"
}

func (rt *Router) moderationSuccess(w http.ResponseWriter, r *http.Request, action string, data map[string]any) {
	if moderationAPIRequest(r) {
		status := http.StatusOK
		if action == "delete" || action == "password-reset" {
			status = http.StatusAccepted
		}
		respondJSON(w, status, data)
		return
	}
	http.Redirect(w, r, rt.moderationUserURL(r.PathValue("id"))+"?saved="+url.QueryEscape(action), http.StatusSeeOther)
}

func (rt *Router) moderationFailure(w http.ResponseWriter, r *http.Request, action string, status int, reason string) {
	if moderationAPIRequest(r) {
		code := "VALIDATION_ERROR"
		message := reason
		if status == http.StatusNotFound {
			code, message = "NOT_FOUND", "user not found"
		}
		if status == http.StatusConflict && reason == "email_unverified" {
			code, message = "EMAIL_NOT_VERIFIED", "user email is not verified"
		}
		if status == http.StatusConflict && reason == "deleted" {
			code, message = "USER_DELETED", "deleted users cannot be re-enabled or deleted again"
		}
		respondAPIError(w, status, code, message)
		return
	}
	http.Redirect(w, r, rt.moderationUserURL(r.PathValue("id"))+"?error="+url.QueryEscape(reason), http.StatusSeeOther)
}

func moderationAPIRequest(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/") || isJSONRequest(r)
}

func (rt *Router) redirectAdminUsersToModeration(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, rt.adminBasePath()+"/moderation/users", http.StatusSeeOther)
}

func (rt *Router) moderationUserURL(id string) string {
	return rt.adminBasePath() + "/moderation/users/" + url.PathEscape(id)
}

func (rt *Router) auditModeration(r *http.Request, userID, event string, details map[string]any) {
	if rt.logger == nil {
		return
	}
	actorID, _ := server.GetUserIDFromContext(r.Context())
	if details == nil {
		details = map[string]any{}
	}
	details["actor_id"] = actorID
	rt.logger.LogAuditSource(actorID, event, "user", "moderation", map[string]any{"user_id": userID, "details": details})
}

func (rt *Router) AuditModeratedUserPurge(userID string) {
	if rt.logger != nil {
		rt.logger.LogAuditSource("system", "user.purged", "user", "scheduler", map[string]any{"user_id": userID})
	}
}

func (rt *Router) moderationAction(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rt.moderateUser(w, r, action)
}

func (rt *Router) deleteModerationUserAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rt.moderateUser(w, r, "delete")
}
