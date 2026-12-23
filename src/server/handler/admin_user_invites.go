package handler

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userInviteCreateRequest struct {
	Username  string     `json:"username"`
	ExpiresAt *time.Time `json:"expires_at"`
	Role      string     `json:"role"`
}

type userInviteResponse struct {
	ID        string     `json:"id"`
	Code      string     `json:"code,omitempty"`
	Username  string     `json:"username"`
	Role      string     `json:"role"`
	Status    string     `json:"status"`
	UseCount  int        `json:"use_count"`
	MaxUses   int        `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

func (rt *Router) listUserInvitesAPI(w http.ResponseWriter, r *http.Request) {
	if !rt.userInvitesEnabled(w, r) {
		return
	}
	invites, err := rt.db.ListInvites(store.InviteScopeUser, "", "")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not load user invitations")
		return
	}
	items := make([]userInviteResponse, 0, len(invites))
	for _, invite := range invites {
		items = append(items, userInviteView(invite, ""))
	}
	respondJSON(w, http.StatusOK, map[string]any{"invites": items})
}

func (rt *Router) getUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	if !rt.userInvitesEnabled(w, r) {
		return
	}
	invite, err := rt.db.GetInvite(store.InviteScopeUser, r.PathValue("id"), "", "")
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	respondJSON(w, http.StatusOK, userInviteView(*invite, ""))
}

func (rt *Router) createUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	if !rt.userInvitesEnabled(w, r) {
		return
	}
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var request userInviteCreateRequest
	if err := decodeUserInviteJSON(r.Body, &request); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid invitation request")
		return
	}
	username, valid := validateAdminCreatedUsername(request.Username, rt.cfg.Server.Users.UsernameBlocklistExtra)
	if !valid {
		respondError(w, http.StatusBadRequest, "Invalid invitation request")
		return
	}
	request.Username = username
	request.Role = strings.TrimSpace(request.Role)
	if request.Role == "" {
		request.Role = "user"
	}
	roleExists, err := rt.db.ServerRoleNameExists(request.Role)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not validate invitation role")
		return
	}
	if !roleExists {
		respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "choose an existing Regular User role")
		return
	}
	expiresAt := request.ExpiresAt
	if expiresAt == nil {
		defaultExpiry := time.Now().UTC().Add(inviteExpirationDuration(rt.cfg.Server.Users.Registration.InviteExpiration))
		expiresAt = &defaultExpiry
	}
	if expiresAt != nil {
		utc := expiresAt.UTC()
		expiresAt = &utc
		if !utc.After(time.Now().UTC()) {
			respondError(w, http.StatusBadRequest, "Invalid invitation request")
			return
		}
	}
	code, err := generateInviteCode()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not create invitation")
		return
	}
	invite, err := rt.db.CreateInvite(store.InviteDraft{
		Scope: store.InviteScopeUser, CreatorType: "admin", CreatorID: adminID,
		Username: request.Username, Role: request.Role, TokenHash: server.HashToken(code), MaxUses: 1,
		ExpiresAt: expiresAt,
	})
	if errors.Is(err, store.ErrDuplicatePendingInvite) {
		respondError(w, http.StatusConflict, "A pending invitation already exists for this username")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "Could not create invitation")
		return
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(adminID, "audit.invite_token_issued", "server.users.invites", "api", map[string]any{"invite_id": invite.ID, "username": invite.Username})
	}
	respondJSON(w, http.StatusCreated, userInviteView(*invite, code))
}

func (rt *Router) revokeUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	if !rt.userInvitesEnabled(w, r) {
		return
	}
	revoked, err := rt.db.RevokeInvite(store.InviteScopeUser, r.PathValue("id"), "", "")
	if err != nil || !revoked {
		http.NotFound(w, r)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id"), "status": "revoked"})
}

type adminUserInvitesPageData struct {
	BaseTemplateData
	Invites []userInviteResponse
	Roles   []store.ServerRole
	NewCode string
}

func (rt *Router) serveAdminUserInvitesPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.user_invites.title")
	base.ActiveNav = "user-invites"
	page := adminUserInvitesPageData{BaseTemplateData: base}
	roles, err := rt.db.ListServerRoles()
	if err != nil {
		http.Error(w, "Could not load roles", http.StatusInternalServerError)
		return
	}
	page.Roles = roles
	invites, err := rt.db.ListInvites(store.InviteScopeUser, "", "")
	if err != nil {
		http.Error(w, "Could not load invitations", http.StatusInternalServerError)
		return
	}
	for _, invite := range invites {
		page.Invites = append(page.Invites, userInviteView(invite, ""))
	}
	if r.URL.Query().Get("created") == "1" {
		page.FlashSuccess = base.T("admin.user_invites.created")
	}
	if r.URL.Query().Get("revoked") == "1" {
		page.FlashSuccess = base.T("admin.user_invites.revoked")
	}
	if r.URL.Query().Get("error") == "invalid" {
		page.FlashError = base.T("admin.user_invites.invalid")
	}
	page.NewCode = rt.consumeInviteReveal(w, r)
	renderTemplate(w, "admin_user_invites", page)
}

func (rt *Router) createUserInviteForm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid invitation request", http.StatusBadRequest)
		return
	}
	username, valid := validateAdminCreatedUsername(r.FormValue("username"), rt.cfg.Server.Users.UsernameBlocklistExtra)
	if !valid {
		http.Redirect(w, r, rt.adminBasePath()+"/users/invites?error=invalid", http.StatusSeeOther)
		return
	}
	role := strings.TrimSpace(r.FormValue("role"))
	if role == "" {
		role = "user"
	}
	roleExists, err := rt.db.ServerRoleNameExists(role)
	if err != nil {
		http.Error(w, "Could not validate invitation role", http.StatusInternalServerError)
		return
	}
	if !roleExists {
		http.Redirect(w, r, rt.adminBasePath()+"/users/invites?error=invalid", http.StatusSeeOther)
		return
	}
	var expiresAt *time.Time
	if raw := strings.TrimSpace(r.FormValue("expires_at")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil || !parsed.After(time.Now().UTC()) {
			http.Redirect(w, r, rt.adminBasePath()+"/users/invites?error=invalid", http.StatusSeeOther)
			return
		}
		utc := parsed.UTC()
		expiresAt = &utc
	} else {
		defaultExpiry := time.Now().UTC().Add(inviteExpirationDuration(rt.cfg.Server.Users.Registration.InviteExpiration))
		expiresAt = &defaultExpiry
	}
	code, err := generateInviteCode()
	if err != nil {
		http.Error(w, "Could not create invitation", http.StatusInternalServerError)
		return
	}
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	invite, err := rt.db.CreateInvite(store.InviteDraft{Scope: store.InviteScopeUser, CreatorType: "admin", CreatorID: adminID, Username: username, Role: role, TokenHash: server.HashToken(code), MaxUses: 1, ExpiresAt: expiresAt})
	if err != nil {
		if errors.Is(err, store.ErrDuplicatePendingInvite) {
			http.Redirect(w, r, rt.adminBasePath()+"/users/invites?error=invalid", http.StatusSeeOther)
			return
		}
		http.Error(w, "Could not create invitation", http.StatusInternalServerError)
		return
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(adminID, "audit.invite_token_issued", "server.users.invites", "web", map[string]any{"invite_id": invite.ID, "username": invite.Username})
	}
	if err := rt.issueInviteReveal(w, r, adminID, code); err != nil {
		http.Error(w, "Invitation created but could not be displayed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBasePath()+"/users/invites?created=1", http.StatusSeeOther)
}

func (rt *Router) revokeUserInviteForm(w http.ResponseWriter, r *http.Request) {
	if _, err := rt.db.RevokeInvite(store.InviteScopeUser, r.PathValue("id"), "", ""); err != nil {
		http.Redirect(w, r, rt.adminBasePath()+"/users/invites?error=invalid", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.adminBasePath()+"/users/invites?revoked=1", http.StatusSeeOther)
}

func (rt *Router) issueInviteReveal(w http.ResponseWriter, r *http.Request, adminID, code string) error {
	key, err := server.GenerateRandomToken(32)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	rt.tokenRevealMu.Lock()
	if rt.tokenReveals == nil {
		rt.tokenReveals = make(map[string]userTokenReveal)
	}
	for existing, reveal := range rt.tokenReveals {
		if !reveal.expires.After(now) {
			delete(rt.tokenReveals, existing)
		}
	}
	rt.tokenReveals[key] = userTokenReveal{userID: adminID, token: code, expires: now.Add(time.Minute)}
	rt.tokenRevealMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "user_invite_view", Value: key, Path: rt.adminBasePath() + "/users/invites", MaxAge: 60, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode})
	return nil
}

func (rt *Router) consumeInviteReveal(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie("user_invite_view")
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: rt.adminBasePath() + "/users/invites", MaxAge: -1, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode})
	adminID, _ := server.GetUserIDFromContext(r.Context())
	rt.tokenRevealMu.Lock()
	reveal, ok := rt.tokenReveals[cookie.Value]
	delete(rt.tokenReveals, cookie.Value)
	rt.tokenRevealMu.Unlock()
	if ok && reveal.userID == adminID && reveal.expires.After(time.Now().UTC()) {
		return reveal.token
	}
	return ""
}

func generateInviteCode() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

type userInviteAcceptancePageData struct {
	BaseTemplateData
	InviteUsername string
	InviteCode     string
}

func (rt *Router) serveUserInviteAcceptance(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	if !rt.cfg.Server.Users.Enabled {
		http.NotFound(w, r)
		return
	}
	invite, err := rt.db.FindUsableInviteByHash(store.InviteScopeUser, server.HashToken(r.PathValue("code")), time.Now().UTC())
	if err != nil || invite.Username == "" {
		http.NotFound(w, r)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("auth.invite.title")
	base.FlashError = r.URL.Query().Get("error")
	data := userInviteAcceptancePageData{BaseTemplateData: base, InviteUsername: invite.Username, InviteCode: r.PathValue("code")}
	renderTemplate(w, "invite_accept", data)
}

func (rt *Router) acceptUserInviteForm(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid invitation request", http.StatusBadRequest)
		return
	}
	_, err := rt.consumeUserInvite(r, r.PathValue("code"), r.FormValue("email"), r.FormValue("password"))
	if err != nil {
		http.Redirect(w, r, rt.authHandlers.authBase()+"/invite/user/"+r.PathValue("code")+"?error=invalid", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.authHandlers.authBase()+"/login?registered=1", http.StatusSeeOther)
}

func (rt *Router) validateUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	if !rt.cfg.Server.Users.Enabled {
		http.NotFound(w, r)
		return
	}
	invite, err := rt.db.FindUsableInviteByHash(store.InviteScopeUser, server.HashToken(r.PathValue("code")), time.Now().UTC())
	if err != nil || invite.Username == "" {
		respondError(w, http.StatusNotFound, "invalid invitation")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"valid": true, "username": invite.Username, "expires_at": invite.ExpiresAt})
}

func (rt *Router) acceptUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padInviteResponse(started)
	if !rt.cfg.Server.Users.Enabled {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeUserInviteJSON(r.Body, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid invitation request")
		return
	}
	user, err := rt.consumeUserInvite(r, r.PathValue("code"), request.Email, request.Password)
	if err != nil {
		respondError(w, http.StatusNotFound, "invalid invitation")
		return
	}
	status := "active"
	if !user.EmailVerified {
		status = "pending_verification"
	}
	userID, err := accountIDJSON(rt.db, "user", user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{"id": userID, "username": user.Username, "email": maskInviteEmail(user.Email), "status": status})
}

func (rt *Router) consumeUserInvite(r *http.Request, code, email, password string) (*store.User, error) {
	if len(code) == 0 || len(code) > 128 {
		return nil, store.ErrInvalidInvite
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if err := rt.authHandlers.auth.ValidatePassword(password); err != nil {
		return nil, err
	}
	created := &store.User{}
	consumed, err := rt.db.ConsumeInvite(store.InviteScopeUser, server.HashToken(code), time.Now().UTC(), func(tx *sql.Tx, invite store.Invite) error {
		username, valid := validateAdminCreatedUsername(invite.Username, rt.cfg.Server.Users.UsernameBlocklistExtra)
		if !valid || username != invite.Username || !rt.inviteEmailAllowed(email) {
			return store.ErrInvalidInvite
		}
		passwordHash, err := server.HashPassword(password)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		created = &store.User{ID: store.NewUUID(), Username: invite.Username, Email: email, PasswordHash: passwordHash, Role: invite.Role, Status: model.StatusActive, EmailVerified: !rt.authHandlers.auth.EmailVerificationRequired(), CreatedAt: now, UpdatedAt: now}
		candidate := &model.User{ID: created.ID, Username: created.Username, Email: created.Email, Role: created.Role, Status: created.Status, EmailVerified: created.EmailVerified}
		if err := candidate.Validate(); err != nil {
			return err
		}
		return rt.db.CreateInvitedUserTx(tx, created)
	})
	if err != nil {
		return nil, err
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(consumed.CreatorID, "audit.invite_token_consumed", "server.users.invites", "auth", map[string]any{"invite_id": consumed.ID, "username": created.Username})
	}
	rt.sendInviteWelcome(r, created)
	return created, nil
}

func (rt *Router) inviteEmailAllowed(email string) bool {
	address := strings.SplitN(email, "@", 2)
	if len(address) != 2 {
		return false
	}
	domain := strings.ToLower(address[1])
	registration := rt.cfg.Server.Users.Registration
	for _, blocked := range registration.BlockedDomains {
		if domain == strings.ToLower(strings.TrimSpace(blocked)) {
			return false
		}
	}
	if len(registration.AllowedDomains) == 0 {
		return true
	}
	for _, allowed := range registration.AllowedDomains {
		if domain == strings.ToLower(strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}

func (rt *Router) sendInviteWelcome(r *http.Request, user *store.User) {
	if user == nil || rt.authHandlers == nil || rt.authHandlers.mailer == nil || !rt.authHandlers.mailer.IsEnabled() {
		return
	}
	verificationURL := ""
	if !user.EmailVerified {
		verificationPath := rt.authHandlers.authBase() + "/verify/"
		if publicURL := rt.authHandlers.requestPublicURL(r, verificationPath); publicURL != "" {
			if token, err := rt.authHandlers.auth.GenerateEmailVerificationToken(user.ID); err == nil {
				verificationURL = publicURL + url.PathEscape(token)
			}
		}
	}
	_ = rt.authHandlers.mailer.SendWelcome(user.Email, user.Username, verificationURL)
}

func maskInviteEmail(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return ""
	}
	local := parts[0]
	if len(local) > 2 {
		local = local[:1] + strings.Repeat("*", len(local)-2) + local[len(local)-1:]
	} else {
		local = strings.Repeat("*", len(local))
	}
	return local + "@" + parts[1]
}

func padInviteResponse(started time.Time) {
	if remaining := 100*time.Millisecond - time.Since(started); remaining > 0 {
		time.Sleep(remaining)
	}
}

func inviteExpirationDuration(value string) time.Duration {
	switch value {
	case "1h":
		return time.Hour
	case "6h":
		return 6 * time.Hour
	case "24h":
		return 24 * time.Hour
	case "48h":
		return 48 * time.Hour
	default:
		return 7 * 24 * time.Hour
	}
}

func (rt *Router) userInvitesEnabled(w http.ResponseWriter, r *http.Request) bool {
	if rt.cfg.Server.Users.Enabled {
		return true
	}
	http.NotFound(w, r)
	return false
}

func userInviteView(invite store.Invite, code string) userInviteResponse {
	return userInviteResponse{
		ID: invite.ID, Code: code, Username: invite.Username, Role: invite.Role,
		Status: invite.InviteStatus(time.Now().UTC()), UseCount: invite.UseCount,
		MaxUses: invite.MaxUses, ExpiresAt: invite.ExpiresAt, CreatedAt: invite.CreatedAt,
	}
}

func decodeUserInviteJSON(reader io.Reader, target any) error {
	data, err := io.ReadAll(io.LimitReader(reader, 1<<20+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("invitation request is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("invitation request contains trailing data")
	}
	return nil
}
