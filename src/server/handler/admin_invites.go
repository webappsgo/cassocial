package handler

import (
	"database/sql"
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

type serverInviteCreateRequest struct {
	ExpiresAt *time.Time `json:"expires_at"`
	MaxUses   *int       `json:"max_uses"`
}

func (rt *Router) createServerInviteAPI(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var request serverInviteCreateRequest
	if err := decodeUserInviteJSON(r.Body, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid invitation request")
		return
	}
	invite, code, err := rt.createServerInvite(adminID, request)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid invitation request")
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{"id": invite.ID, "url": rt.buildURL(r, rt.authHandlers.authBase()+"/invite/server/"+url.PathEscape(code)), "expires_at": invite.ExpiresAt, "max_uses": invite.MaxUses})
}

func (rt *Router) listServerInvitesAPI(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	invites, err := rt.db.ListInvites(store.InviteScopeServer, "admin", adminID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not load invitations")
		return
	}
	type inviteItem struct {
		ID        string     `json:"id"`
		Status    string     `json:"status"`
		UseCount  int        `json:"use_count"`
		MaxUses   int        `json:"max_uses"`
		ExpiresAt *time.Time `json:"expires_at"`
		CreatedAt time.Time  `json:"created_at"`
	}
	items := make([]inviteItem, 0, len(invites))
	for _, invite := range invites {
		items = append(items, inviteItem{ID: invite.ID, Status: invite.InviteStatus(time.Now().UTC()), UseCount: invite.UseCount, MaxUses: invite.MaxUses, ExpiresAt: invite.ExpiresAt, CreatedAt: invite.CreatedAt})
	}
	respondJSON(w, http.StatusOK, map[string]any{"invites": items})
}

func (rt *Router) revokeServerInviteAPI(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	revoked, err := rt.db.RevokeInvite(store.InviteScopeServer, r.PathValue("id"), "admin", adminID)
	if err != nil || !revoked {
		http.NotFound(w, r)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id"), "status": "revoked"})
}

func (rt *Router) createServerInvite(adminID string, request serverInviteCreateRequest) (*store.Invite, string, error) {
	maxUses := 1
	if request.MaxUses != nil {
		maxUses = *request.MaxUses
	}
	if maxUses < 0 || maxUses > 100 {
		return nil, "", errors.New("invalid max uses")
	}
	expiresAt := request.ExpiresAt
	if expiresAt == nil {
		defaultExpiry := time.Now().UTC().Add(inviteExpirationDuration(rt.cfg.Server.Users.Registration.InviteExpiration))
		expiresAt = &defaultExpiry
	} else {
		utc := expiresAt.UTC()
		expiresAt = &utc
		if !utc.After(time.Now().UTC()) {
			return nil, "", errors.New("expiration must be in the future")
		}
	}
	code, err := generateInviteCode()
	if err != nil {
		return nil, "", err
	}
	invite, err := rt.db.CreateInvite(store.InviteDraft{Scope: store.InviteScopeServer, CreatorType: "admin", CreatorID: adminID, TokenHash: server.HashToken(code), MaxUses: maxUses, ExpiresAt: expiresAt})
	if err != nil {
		return nil, "", err
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(adminID, "audit.invite_token_issued", "server.admins.invites", "admin", map[string]any{"invite_id": invite.ID, "max_uses": maxUses})
	}
	return invite, code, nil
}

type adminInvitesPageData struct {
	BaseTemplateData
	Invites   []userInviteResponse
	InviteURL string
}

func (rt *Router) serveAdminInvitesPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.invites.title")
	base.ActiveNav = "admin-invites"
	page := adminInvitesPageData{BaseTemplateData: base}
	invites, err := rt.db.ListInvites(store.InviteScopeServer, "admin", adminID)
	if err != nil {
		http.Error(w, "Could not load invitations", http.StatusInternalServerError)
		return
	}
	for _, invite := range invites {
		page.Invites = append(page.Invites, userInviteView(invite, ""))
	}
	page.InviteURL = rt.consumeServerInviteReveal(w, r, adminID)
	if r.URL.Query().Get("error") == "invalid" {
		page.FlashError = base.T("admin.invites.invalid")
	}
	if r.URL.Query().Get("created") == "1" {
		page.FlashSuccess = base.T("admin.invites.created")
	}
	if r.URL.Query().Get("revoked") == "1" {
		page.FlashSuccess = base.T("admin.invites.revoked")
	}
	renderTemplate(w, "admin_invites", page)
}

func (rt *Router) createServerInviteForm(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	request := serverInviteCreateRequest{}
	if raw := strings.TrimSpace(r.FormValue("expires_at")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Redirect(w, r, rt.adminBasePath()+"/admins/invite?error=invalid", http.StatusSeeOther)
			return
		}
		request.ExpiresAt = &parsed
	}
	if raw := strings.TrimSpace(r.FormValue("max_uses")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			http.Redirect(w, r, rt.adminBasePath()+"/admins/invite?error=invalid", http.StatusSeeOther)
			return
		}
		request.MaxUses = &value
	}
	invite, code, err := rt.createServerInvite(adminID, request)
	if err != nil {
		http.Redirect(w, r, rt.adminBasePath()+"/admins/invite?error=invalid", http.StatusSeeOther)
		return
	}
	_ = invite
	if err := rt.issueServerInviteReveal(w, r, adminID, code); err != nil {
		http.Error(w, "Could not display invitation", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBasePath()+"/admins/invite?created=1", http.StatusSeeOther)
}

func (rt *Router) revokeServerInviteForm(w http.ResponseWriter, r *http.Request) {
	adminID, _ := server.GetUserIDFromContext(r.Context())
	_, _ = rt.db.RevokeInvite(store.InviteScopeServer, r.PathValue("id"), "admin", adminID)
	http.Redirect(w, r, rt.adminBasePath()+"/admins/invite?revoked=1", http.StatusSeeOther)
}

func (rt *Router) issueServerInviteReveal(w http.ResponseWriter, r *http.Request, adminID, code string) error {
	key, err := server.GenerateRandomToken(32)
	if err != nil {
		return err
	}
	rt.tokenRevealMu.Lock()
	if rt.tokenReveals == nil {
		rt.tokenReveals = make(map[string]userTokenReveal)
	}
	rt.tokenReveals[key] = userTokenReveal{userID: adminID, token: code, expires: time.Now().UTC().Add(time.Minute)}
	rt.tokenRevealMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "admin_invite_view", Value: key, Path: rt.adminBasePath() + "/admins/invite", MaxAge: 60, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode})
	return nil
}

func (rt *Router) consumeServerInviteReveal(w http.ResponseWriter, r *http.Request, adminID string) string {
	cookie, err := r.Cookie("admin_invite_view")
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: rt.adminBasePath() + "/admins/invite", MaxAge: -1, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode})
	rt.tokenRevealMu.Lock()
	reveal, ok := rt.tokenReveals[cookie.Value]
	delete(rt.tokenReveals, cookie.Value)
	rt.tokenRevealMu.Unlock()
	if ok && reveal.userID == adminID && reveal.expires.After(time.Now().UTC()) {
		return rt.buildURL(r, rt.authHandlers.authBase()+"/invite/server/"+url.PathEscape(reveal.token))
	}
	return ""
}

func (rt *Router) validateServerInviteAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	invite, err := rt.db.FindUsableInviteByHash(store.InviteScopeServer, server.HashToken(r.PathValue("code")), time.Now().UTC())
	if err != nil {
		respondError(w, http.StatusNotFound, "invalid invitation")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"valid": true, "expires_at": invite.ExpiresAt, "max_uses": invite.MaxUses, "use_count": invite.UseCount})
}

func (rt *Router) acceptServerInviteAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	var request struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeUserInviteJSON(r.Body, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid invitation request")
		return
	}
	admin, err := rt.consumeServerInvite(r.PathValue("code"), request.Username, request.Email, request.Password)
	if err != nil {
		respondError(w, http.StatusNotFound, "invalid invitation")
		return
	}
	adminID, err := accountIDJSON(rt.db, "admin", admin.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{"id": adminID, "username": admin.Username, "email": maskInviteEmail(admin.Email)})
}

type serverInviteAcceptancePageData struct {
	BaseTemplateData
	InviteCode string
}

func (rt *Router) serveServerInviteAcceptance(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	w.Header().Set("Cache-Control", "no-store, private")
	if _, err := rt.db.FindUsableInviteByHash(store.InviteScopeServer, server.HashToken(r.PathValue("code")), time.Now().UTC()); err != nil {
		http.NotFound(w, r)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("auth.admin_invite.title")
	base.FlashError = r.URL.Query().Get("error")
	renderTemplate(w, "admin_invite_accept", serverInviteAcceptancePageData{BaseTemplateData: base, InviteCode: r.PathValue("code")})
}

func (rt *Router) acceptServerInviteForm(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid invitation request", http.StatusBadRequest)
		return
	}
	_, err := rt.consumeServerInvite(r.PathValue("code"), r.FormValue("username"), r.FormValue("email"), r.FormValue("password"))
	if err != nil {
		http.Redirect(w, r, rt.authHandlers.authBase()+"/invite/server/"+r.PathValue("code")+"?error=invalid", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.authHandlers.authBase()+"/login?registered=1", http.StatusSeeOther)
}

func (rt *Router) consumeServerInvite(code, username, email, password string) (*store.ServerAdmin, error) {
	username = strings.TrimSpace(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if len(code) == 0 || len(code) > 128 || len(username) < 3 || len(username) > 30 || server.IsReservedName(username) || !modelEmailValid(email) {
		return nil, store.ErrInvalidInvite
	}
	if err := rt.authHandlers.auth.ValidatePassword(password); err != nil {
		return nil, store.ErrInvalidInvite
	}
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		return nil, err
	}
	created := &store.ServerAdmin{Username: username, Email: email, EmailVerified: rt.authHandlers == nil || rt.authHandlers.auth == nil || !rt.authHandlers.auth.EmailVerificationRequired(), PasswordHash: passwordHash}
	consumed, err := rt.db.ConsumeInvite(store.InviteScopeServer, server.HashToken(code), time.Now().UTC(), func(tx *sql.Tx, invite store.Invite) error {
		if invite.Scope != store.InviteScopeServer {
			return store.ErrInvalidInvite
		}
		return rt.db.CreateInvitedServerAdminTx(tx, created)
	})
	if err != nil {
		return nil, err
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(consumed.CreatorID, "audit.invite_token_consumed", "server.admins.invites", "auth", map[string]any{"invite_id": consumed.ID, "username": created.Username})
	}
	return created, nil
}

func modelEmailValid(email string) bool {
	candidate := &model.User{Username: "invite-user", Email: email, Role: model.RoleUser, Status: model.StatusActive}
	return candidate.Validate() == nil
}
