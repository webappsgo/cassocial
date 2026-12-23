package handler

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

type profileFormData struct {
	BaseTemplateData
	Profile *store.Profile
	IsNew   bool
}

type linksPageData struct {
	BaseTemplateData
	Profile *store.Profile
	Links   []*store.Link
}

type userSessionsPageData struct {
	BaseTemplateData
	Sessions []*userSessionRow
}

type userSessionRow struct {
	ID           string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	LastActivity time.Time
	IPAddress    string
	UserAgent    string
	Current      bool
}

var profileSlugPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,50}$`)

func (rt *Router) serveUserSessionsPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	sessions, err := rt.db.ListWebSessions(userID, "user")
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	currentID := ""
	if cookie, err := r.Cookie("user_session"); err == nil {
		currentID = cookie.Value
	}
	rows := make([]*userSessionRow, 0, len(sessions))
	for _, session := range sessions {
		if session.ExpiresAt.Before(time.Now()) {
			continue
		}
		rows = append(rows, &userSessionRow{
			ID: session.ID, CreatedAt: session.CreatedAt, ExpiresAt: session.ExpiresAt,
			LastActivity: session.LastActivity, IPAddress: session.IPAddress,
			UserAgent: session.UserAgent, Current: session.MatchesCookieToken(currentID),
		})
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.sessions.title")
	if r.URL.Query().Get("error") != "" {
		base.FlashError = rt.userAccountMessage(r, "error.server")
	}
	base.FlashSuccess = r.URL.Query().Get("saved")
	renderTemplate(w, "user_sessions", userSessionsPageData{BaseTemplateData: base, Sessions: rows})
}

func (rt *Router) revokeUserSession(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.invalid_form"), http.StatusBadRequest)
		return
	}
	sessionID := r.PathValue("id")
	session, err := rt.db.GetWebSessionByID(sessionID, "user")
	if err != nil || session.SubjectID != userID {
		http.NotFound(w, r)
		return
	}
	if err := rt.db.DeleteWebSession(sessionID, "user"); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	if cookie, err := r.Cookie("user_session"); err == nil && session.MatchesCookieToken(cookie.Value) {
		http.SetCookie(w, expiredSessionCookie("user_session", r))
		http.Redirect(w, r, "/server/auth/login?signed_out=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users/security/sessions?saved=1", http.StatusSeeOther)
}

func (rt *Router) serveProfileForm(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	profileID := r.PathValue("id")
	isNew := profileID == "new"
	var profile *store.Profile
	if isNew {
		profile = &store.Profile{IsPublic: true, ShowUsernames: true, AnalyticsEnabled: true, QRCodeEnabled: true}
	} else {
		var err error
		profile, err = rt.db.GetProfileByID(profileID)
		if err != nil || profile.UserID != userID {
			http.NotFound(w, r)
			return
		}
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "profile.title")
	if isNew {
		base.MetaTitle = rt.userAccountMessage(r, "profile.create")
	}
	base.FlashError = rt.profileMessage(r, r.URL.Query().Get("error"))
	base.FlashSuccess = r.URL.Query().Get("saved")
	renderTemplate(w, "profile_form", profileFormData{BaseTemplateData: base, Profile: profile, IsNew: isNew})
}

func (rt *Router) saveProfileForm(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.invalid_form"), http.StatusBadRequest)
		return
	}
	isPublic, err := config.ParseBool(r.FormValue("is_public"), false)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	showUsernames, err := config.ParseBool(r.FormValue("show_usernames"), false)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	profileID := r.PathValue("id")
	isNew := profileID == "new"
	profile := &store.Profile{UserID: userID, IsPublic: isPublic, ShowUsernames: showUsernames, AnalyticsEnabled: true, QRCodeEnabled: true}
	if isNew {
		profile.ID = generateUUID()
		profile.ThemeID = "00000000-0000-0000-0000-000000000001"
		count, err := rt.db.CountProfilesByUserID(userID)
		if err != nil {
			http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
			return
		}
		maxProfiles := rt.cfg.Cassocial.MaxProfilesPerUser
		if configured, err := rt.db.GetSetting("max_profiles_per_user"); err == nil && configured != "" {
			var parsed int
			if _, scanErr := fmt.Sscan(configured, &parsed); scanErr == nil && parsed > 0 {
				maxProfiles = parsed
			}
		}
		if maxProfiles > 0 && count >= maxProfiles {
			rt.profileFormError(w, r, "profile.error.profile_limit")
			return
		}
	} else {
		profile, err = rt.db.GetProfileByID(profileID)
		if err != nil || profile.UserID != userID {
			http.NotFound(w, r)
			return
		}
		profile.IsPublic = isPublic
		profile.ShowUsernames = showUsernames
	}
	profile.Slug = strings.ToLower(strings.TrimSpace(r.FormValue("slug")))
	profile.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
	profile.Bio = strings.TrimSpace(r.FormValue("bio"))
	profile.AvatarURL = strings.TrimSpace(r.FormValue("avatar_url"))
	profile.HeaderImageURL = strings.TrimSpace(r.FormValue("header_image_url"))
	profile.MetaTitle = strings.TrimSpace(r.FormValue("meta_title"))
	profile.MetaDescription = strings.TrimSpace(r.FormValue("meta_description"))
	if !profileSlugPattern.MatchString(profile.Slug) {
		rt.profileFormError(w, r, "profile.error.slug_invalid")
		return
	}
	if existing, err := rt.db.GetProfileBySlug(profile.Slug); err == nil && existing.ID != profile.ID {
		rt.profileFormError(w, r, "profile.error.address_taken")
		return
	}
	check := &model.Profile{Slug: profile.Slug, DisplayName: profile.DisplayName, Bio: profile.Bio, MetaTitle: profile.MetaTitle, MetaDescription: profile.MetaDescription}
	if err := check.Validate(); err != nil {
		rt.profileFormError(w, r, profileValidationMessage(err))
		return
	}
	for _, raw := range []string{profile.AvatarURL, profile.HeaderImageURL} {
		if raw != "" {
			parsed, err := url.ParseRequestURI(raw)
			if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
				rt.profileFormError(w, r, "profile.error.image_url_invalid")
				return
			}
		}
	}
	if isNew {
		if err := rt.db.CreateProfile(profile); err != nil {
			rt.profileFormError(w, r, "profile.error.save_failed")
			return
		}
	} else if err := rt.db.UpdateProfile(profile); err != nil {
		rt.profileFormError(w, r, "profile.error.save_failed")
		return
	}
	http.Redirect(w, r, "/users/profiles/"+profile.ID+"?saved=1", http.StatusSeeOther)
}

func (rt *Router) profileFormError(w http.ResponseWriter, r *http.Request, message string) {
	id := r.PathValue("id")
	if id == "" {
		id = "new"
	}
	http.Redirect(w, r, "/users/profiles/"+id+"?error="+url.QueryEscape(message), http.StatusSeeOther)
}

func (rt *Router) profileLinksError(w http.ResponseWriter, r *http.Request, profileID, message string) {
	http.Redirect(w, r, "/users/profiles/"+profileID+"/links?error="+url.QueryEscape(message), http.StatusSeeOther)
}

func (rt *Router) profileMessage(r *http.Request, key string) string {
	switch key {
	case "profile.error.profile_limit", "profile.error.slug_invalid", "profile.error.address_taken",
		"profile.error.display_name_too_long", "profile.error.bio_too_long", "profile.error.page_title_too_long",
		"profile.error.page_description_too_long", "profile.error.image_url_invalid", "profile.error.save_failed",
		"profile.error.link_title_too_long", "profile.error.destination_invalid", "profile.error.link_limit",
		"profile.error.icon_url_invalid":
		return rt.userAccountMessage(r, key)
	default:
		if key == "" {
			return ""
		}
		return rt.userAccountMessage(r, "profile.error.invalid")
	}
}

func profileValidationMessage(err error) string {
	switch {
	case errors.Is(err, model.ErrInvalidSlug):
		return "profile.error.slug_invalid"
	case errors.Is(err, model.ErrDisplayNameTooLong):
		return "profile.error.display_name_too_long"
	case errors.Is(err, model.ErrBioTooLong):
		return "profile.error.bio_too_long"
	case errors.Is(err, model.ErrMetaTitleTooLong):
		return "profile.error.page_title_too_long"
	case errors.Is(err, model.ErrMetaDescriptionTooLong):
		return "profile.error.page_description_too_long"
	case errors.Is(err, model.ErrTitleTooLong):
		return "profile.error.link_title_too_long"
	case errors.Is(err, model.ErrInvalidURL):
		return "profile.error.destination_invalid"
	default:
		return "profile.error.invalid"
	}
}

func (rt *Router) deleteProfileForm(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.invalid_form"), http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	profile, err := rt.db.GetProfileByID(id)
	if err != nil || profile.UserID != userID {
		http.NotFound(w, r)
		return
	}
	if err := rt.db.DeleteProfile(id); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/?deleted=1", http.StatusSeeOther)
}

func (rt *Router) serveProfileLinksPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	profile, err := rt.db.GetProfileByID(r.PathValue("id"))
	if err != nil || profile.UserID != userID {
		http.NotFound(w, r)
		return
	}
	links, err := rt.db.GetLinksByProfileID(profile.ID)
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "profile.links")
	base.FlashError = rt.profileMessage(r, r.URL.Query().Get("error"))
	base.FlashSuccess = r.URL.Query().Get("saved")
	renderTemplate(w, "profile_links", linksPageData{BaseTemplateData: base, Profile: profile, Links: links})
}

func (rt *Router) createProfileLinkForm(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.invalid_form"), http.StatusBadRequest)
		return
	}
	profileID := r.PathValue("id")
	profile, err := rt.db.GetProfileByID(profileID)
	if err != nil || profile.UserID != userID {
		http.NotFound(w, r)
		return
	}
	count, err := rt.db.CountLinksByProfileID(profileID)
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	if maxLinks := rt.cfg.Cassocial.MaxLinksPerProfile; maxLinks > 0 && count >= maxLinks {
		rt.profileLinksError(w, r, profileID, "profile.error.link_limit")
		return
	}
	link := &model.Link{ProfileID: profileID, Title: strings.TrimSpace(r.FormValue("title")), URL: strings.TrimSpace(r.FormValue("url")), Username: strings.TrimSpace(r.FormValue("username")), IconURL: strings.TrimSpace(r.FormValue("icon_url")), IsActive: true, Position: count}
	if err := link.Validate(); err != nil {
		rt.profileLinksError(w, r, profileID, profileValidationMessage(err))
		return
	}
	if link.IconURL != "" {
		parsed, err := url.ParseRequestURI(link.IconURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			rt.profileLinksError(w, r, profileID, "profile.error.icon_url_invalid")
			return
		}
	}
	entry := &store.Link{ID: generateUUID(), ProfileID: profileID, Title: link.Title, URL: link.URL, Username: link.Username, IconURL: link.IconURL, Position: count, IsActive: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := rt.db.CreateLink(entry); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/profiles/"+profileID+"/links?saved=1", http.StatusSeeOther)
}

func (rt *Router) updateProfileLinkForm(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.invalid_form"), http.StatusBadRequest)
		return
	}
	link, err := rt.db.GetLinkByID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	profile, err := rt.db.GetProfileByID(link.ProfileID)
	if err != nil || profile.UserID != userID {
		http.NotFound(w, r)
		return
	}
	link.Title = strings.TrimSpace(r.FormValue("title"))
	link.URL = strings.TrimSpace(r.FormValue("url"))
	link.Username = strings.TrimSpace(r.FormValue("username"))
	if err := (&model.Link{Title: link.Title, URL: link.URL}).Validate(); err != nil {
		rt.profileLinksError(w, r, profile.ID, profileValidationMessage(err))
		return
	}
	if err := rt.db.UpdateLink(link); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/profiles/"+profile.ID+"/links?saved=1", http.StatusSeeOther)
}

func (rt *Router) deleteProfileLinkForm(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	link, err := rt.db.GetLinkByID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	profile, err := rt.db.GetProfileByID(link.ProfileID)
	if err != nil || profile.UserID != userID {
		http.NotFound(w, r)
		return
	}
	if err := rt.db.DeleteLink(link.ID); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/profiles/"+profile.ID+"/links?saved=1", http.StatusSeeOther)
}
