package handler

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

var adminCreatedUsernamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

type adminCreateUserRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
}

func (rt *Router) createAdminUserAPI(w http.ResponseWriter, r *http.Request) {
	var request adminCreateUserRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid user request")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		respondError(w, http.StatusBadRequest, "request must contain one JSON object")
		return
	}
	username, ok := validateAdminCreatedUsername(request.Username, rt.cfg.Server.Users.UsernameBlocklistExtra)
	if !ok {
		respondError(w, http.StatusBadRequest, "invalid username")
		return
	}
	email, ok := normalizeAdminCreatedEmail(request.Email)
	if !ok {
		respondError(w, http.StatusBadRequest, "invalid email")
		return
	}
	role := strings.ToLower(strings.TrimSpace(request.Role))
	if role == "" {
		role = "user"
	}
	if role != "admin" && role != "moderator" && role != "user" {
		respondError(w, http.StatusBadRequest, "invalid user role")
		return
	}

	activationURL, originAvailable := rt.userActivationURL(r, "origin-check")
	if !originAvailable {
		respondAPIError(w, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", "a public activation origin is required")
		return
	}
	_ = activationURL
	for _, field := range []struct{ column, value string }{{"username", username}, {"email", email}} {
		var count int
		if err := rt.db.QueryRowR("SELECT COUNT(*) FROM users WHERE LOWER("+field.column+") = ?", field.value).Scan(&count); err != nil {
			respondError(w, http.StatusInternalServerError, "could not check account availability")
			return
		}
		if count != 0 {
			respondError(w, http.StatusConflict, field.column+" already exists")
			return
		}
	}
	rawToken, err := newUserActivationToken()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not create activation token")
		return
	}
	user := &store.User{Username: username, Email: email, Role: role, Status: "pending"}
	now := time.Now().UTC()
	if err := rt.db.CreatePendingUserActivation(user, rawToken, now); err != nil {
		var count int
		for _, value := range []struct{ column, value string }{{"username", username}, {"email", email}} {
			if checkErr := rt.db.QueryRowR("SELECT COUNT(*) FROM users WHERE LOWER("+value.column+") = ?", value.value).Scan(&count); checkErr != nil {
				respondError(w, http.StatusInternalServerError, "could not check account availability")
				return
			}
			if count != 0 {
				respondError(w, http.StatusConflict, value.column+" already exists")
				return
			}
		}
		respondError(w, http.StatusInternalServerError, "could not create user account")
		return
	}
	activationURL, _ = rt.userActivationURL(r, rawToken)
	responseURL := activationURL
	delivery := "unavailable"
	if mailer := rt.authHandlers.mailer; mailer != nil && mailer.IsEnabled() {
		body := "Set a password for your Cassocial account by opening this one-time link:\n\n" + activationURL + "\n\nThis link expires in 24 hours."
		if err := mailer.SendPlain(email, "", "Activate your Cassocial account", body); err == nil {
			delivery = "sent"
			responseURL = ""
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	userID, err := accountIDJSON(rt.db, "user", user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{
		"id": userID, "username": username, "email": maskInviteEmail(email),
		"status": "pending_activation", "activation_url": nullableString(responseURL), "delivery": delivery,
	})
}

func validateAdminCreatedUsername(value string, extra ...[]string) (string, bool) {
	username := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(norm.NFKC.String(value)), "@"))
	var blocklistExtra []string
	if len(extra) != 0 {
		blocklistExtra = extra[0]
	}
	if len(username) < 2 || len(username) > 39 || !adminCreatedUsernamePattern.MatchString(username) || strings.Contains(username, "--") || server.IsReservedName(username) || server.IsBlockedUsername(username, blocklistExtra) {
		return "", false
	}
	return username, true
}

func normalizeAdminCreatedEmail(value string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(norm.NFKC.String(value)))
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || strings.Count(email, "@") != 1 || len(email) > 320 {
		return "", false
	}
	return email, true
}

func newUserActivationToken() (string, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
