package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func (rt *Router) adoptAdminProfileTokenForm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		rt.rejectAdminProfileTokenAdoption(r)
		rt.renderAdminProfileAdoptionResult(w, r, false)
		return
	}
	if !validAdminProfileTokenForm(r.PostForm, true) {
		rt.rejectAdminProfileTokenAdoption(r)
		rt.renderAdminProfileAdoptionResult(w, r, false)
		return
	}
	adminID, _, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	existing := strings.TrimSpace(r.PostForm.Get("existing_token"))
	password := r.PostForm.Get("current_password")
	if !strings.HasPrefix(existing, "adm_") || !server.VerifyPassword(password, admin.PasswordHash) || !rt.verifyAdminProfileTOTP(admin, r.PostForm.Get("totp_code")) {
		rt.rejectAdminProfileTokenAdoption(r)
		rt.renderAdminProfileAdoptionResult(w, r, false)
		return
	}
	hash := server.HashToken(existing)
	metadata, err := rt.db.LookupAPIToken(hash)
	if err != nil || metadata.OwnerType != "admin" || metadata.OwnerID != adminID || metadata.Scope == "agent" {
		rt.rejectAdminProfileTokenAdoption(r)
		rt.renderAdminProfileAdoptionResult(w, r, false)
		return
	}
	adopted, err := rt.db.AdoptAdminAPIToken(adminID, hash)
	if err != nil {
		if errors.Is(err, store.ErrAPITokenRevoked) {
			rt.rejectAdminProfileTokenAdoption(r)
			rt.renderAdminProfileAdoptionResult(w, r, false)
			return
		}
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if !adopted {
		rt.rejectAdminProfileTokenAdoption(r)
		rt.renderAdminProfileAdoptionResult(w, r, false)
		return
	}
	rt.renderAdminProfileAdoptionResult(w, r, true)
}

func (rt *Router) rejectAdminProfileTokenAdoption(r *http.Request) {
	rt.recordAuthFailure(server.ClientIP(r))
}

func (rt *Router) renderAdminProfileAdoptionResult(w http.ResponseWriter, r *http.Request, success bool) {
	adminID, _, admin, email, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.profile.title")
	base.ActiveNav = "profile"
	data := adminProfilePageData{BaseTemplateData: base, Admin: admin, Email: email, TwoFactor: admin.TwoFactorEnabled}
	data.ProfileToken, _ = rt.db.GetAdminAPITokenByName(adminID, "profile")
	if success {
		data.SuccessMessage = base.T("users.email.saved")
	} else {
		data.ErrorMessage = base.T("users.email.invalid_credentials")
		w.WriteHeader(http.StatusUnauthorized)
	}
	renderTemplate(w, "admin_profile", data)
}
