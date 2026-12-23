package handler

import (
	"crypto/md5"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"

	commonhttputil "github.com/webappsgo/cassocial/src/common/httputil"
	"github.com/webappsgo/cassocial/src/server"
)

type publicUserProfile struct {
	ID          any       `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Bio         string    `json:"bio"`
	AvatarURL   string    `json:"avatar_url"`
	Website     string    `json:"website"`
	Location    string    `json:"location,omitempty"`
	Email       string    `json:"email,omitempty"`
	Verified    bool      `json:"verified"`
	CreatedAt   time.Time `json:"created_at"`
}

type publicUserProfilePageData struct {
	BaseTemplateData
	Profile publicUserProfile
}

func (rt *Router) servePublicUserProfile(w http.ResponseWriter, r *http.Request) {
	switch commonhttputil.FrontendResponseFormat(r) {
	case "json":
		rt.getPublicUserProfile(w, r)
		return
	case "text":
		rt.getPublicUserProfileText(w, r)
		return
	}
	profile, status := rt.loadPublicUserProfile(r)
	if status != http.StatusOK {
		key := "error.server"
		if status == http.StatusNotFound {
			key = "error.not_found"
		}
		http.Error(w, rt.userAccountMessage(r, key), status)
		return
	}
	base := publicProfileBase(rt, r)
	base.MetaTitle = profile.Username
	if profile.DisplayName != "" {
		base.MetaTitle = profile.DisplayName
	}
	base.MetaDescription = profile.Bio
	renderTemplate(w, "user_public_profile", publicUserProfilePageData{BaseTemplateData: base, Profile: profile})
}

func (rt *Router) getPublicUserProfile(w http.ResponseWriter, r *http.Request) {
	if commonhttputil.APIResponseFormat(r) == "text" {
		rt.getPublicUserProfileText(w, r)
		return
	}
	profile, status := rt.loadPublicUserProfile(r)
	if status != http.StatusOK {
		key := "error.server"
		if status == http.StatusNotFound {
			key = "error.not_found"
		}
		respondError(w, status, rt.userAccountMessage(r, key))
		return
	}
	w.Header().Set("Cache-Control", "no-store, private")
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": profile})
}

func (rt *Router) getPublicUserProfileText(w http.ResponseWriter, r *http.Request) {
	profile, status := rt.loadPublicUserProfile(r)
	if status != http.StatusOK {
		key := "error.server"
		if status == http.StatusNotFound {
			key = "error.not_found"
		}
		http.Error(w, rt.userAccountMessage(r, key), status)
		return
	}
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "Username: %s\n", cleanPublicText(profile.Username))
	if profile.DisplayName != "" {
		_, _ = fmt.Fprintf(w, "Name: %s\n", cleanPublicText(profile.DisplayName))
	}
	if profile.Bio != "" {
		_, _ = fmt.Fprintf(w, "Bio: %s\n", cleanPublicText(profile.Bio))
	}
	if profile.Website != "" {
		_, _ = fmt.Fprintf(w, "Website: %s\n", cleanPublicText(profile.Website))
	}
	if profile.Email != "" {
		_, _ = fmt.Fprintf(w, "Email: %s\n", cleanPublicText(profile.Email))
	}
	if profile.Location != "" {
		_, _ = fmt.Fprintf(w, "Location: %s\n", cleanPublicText(profile.Location))
	}
	base := publicProfileBase(rt, r)
	_, _ = fmt.Fprintf(w, "Created: %s\n", formatTemplateTime(profile.CreatedAt, base.UserDateFormat, base.UserTimeFormat, base.Lang, templateZone(base), base.T))
}

func publicProfileBase(rt *Router, r *http.Request) BaseTemplateData {
	if rt.i18n != nil {
		return newBaseData(rt, r)
	}
	base := rt.healthPageBase(r, healthProject{})
	base.DateTimeZone = resolveDateTimeZone(rt, r)
	base.UserDateFormat = "auto"
	base.UserTimeFormat = "auto"
	return base
}

func (rt *Router) loadPublicUserProfile(r *http.Request) (publicUserProfile, int) {
	username := strings.TrimSpace(strings.TrimSuffix(r.PathValue("username"), ".txt"))
	if username == "" {
		return publicUserProfile{}, http.StatusNotFound
	}
	user, err := rt.db.GetUserByUsername(username)
	if err != nil || user.Status != "active" {
		return publicUserProfile{}, http.StatusNotFound
	}
	accountID, err := accountIDJSON(rt.db, "user", user.ID)
	if err != nil {
		return publicUserProfile{}, http.StatusInternalServerError
	}
	requestingUserID, authenticated := server.GetUserIDFromContext(r.Context())
	if !authenticated || requestingUserID != user.ID {
		visibility, err := rt.db.GetUserVisibility(user.ID)
		if err != nil || visibility != "public" {
			return publicUserProfile{}, http.StatusNotFound
		}
	}
	settings, err := rt.db.GetUserSettings(user.ID)
	if err != nil {
		log.Printf("failed to read public account preferences: %v", err)
		return publicUserProfile{}, http.StatusInternalServerError
	}
	avatarURL := settings.Account.AvatarURL
	if avatarURL == "" {
		emailHash := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(user.Email))))
		avatarURL = fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=256&d=identicon", emailHash)
	}
	profile := publicUserProfile{
		ID:       accountID,
		Username: user.Username, DisplayName: settings.Account.DisplayName, Bio: settings.Account.Bio,
		AvatarURL: avatarURL, Website: settings.Account.Website, Location: settings.Account.Location,
		Verified:  user.EmailVerified,
		CreatedAt: user.CreatedAt.UTC(),
	}
	if settings.Privacy.ShowEmail {
		profile.Email = user.Email
	}
	return profile, http.StatusOK
}

func cleanPublicText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
}
