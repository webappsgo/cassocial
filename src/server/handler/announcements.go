package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type announcementPageData struct {
	BaseTemplateData
	Announcements config.AnnouncementConfig
}

func (rt *Router) serveAdminAnnouncements(w http.ResponseWriter, r *http.Request) {
	announcements := rt.cfg.Web.Announcements
	announcements.Messages = append([]config.AnnouncementMessage(nil), announcements.Messages...)
	if r.URL.Query().Get("add") == "1" {
		announcements.Messages = append(announcements.Messages, config.AnnouncementMessage{Type: "info"})
	}
	data := announcementPageData{BaseTemplateData: newBaseData(rt, r), Announcements: announcements}
	data.MetaTitle = data.T("admin.announcements.title")
	data.ActiveNav = "announcements"
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = "Announcements were saved."
	}
	renderTemplate(w, "admin_announcements", data)
}

func (rt *Router) updateAdminAnnouncements(w http.ResponseWriter, r *http.Request) {
	var next config.AnnouncementConfig
	addAnother := false
	isAPI := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
	if isAPI {
		var payload struct {
			Web struct {
				Announcements *struct {
					Enabled  *bool                         `json:"enabled"`
					Messages *[]config.AnnouncementMessage `json:"messages"`
				} `json:"announcements"`
			} `json:"web"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&payload); err != nil {
			respondError(w, http.StatusBadRequest, "invalid announcement configuration")
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			respondError(w, http.StatusBadRequest, "invalid announcement configuration")
			return
		}
		if payload.Web.Announcements == nil || payload.Web.Announcements.Enabled == nil || payload.Web.Announcements.Messages == nil {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "enabled and messages are required")
			return
		}
		next = config.AnnouncementConfig{Enabled: *payload.Web.Announcements.Enabled, Messages: *payload.Web.Announcements.Messages}
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		next.Enabled = r.FormValue("enabled") == "on" || r.FormValue("enabled") == "true"
		addAnother = r.FormValue("action") == "add"
		for _, i := range announcementFormIndices(r.PostForm) {
			prefix := "messages[" + strconv.Itoa(i) + "]"
			id := r.FormValue(prefix + ".id")
			title := r.FormValue(prefix + ".title")
			messageText := r.FormValue(prefix + ".message")
			dismissible := r.FormValue(prefix+".dismissible") == "on"
			startValue := r.FormValue(prefix + ".start")
			endValue := r.FormValue(prefix + ".end")
			deleteMessage := r.FormValue(prefix+".delete") == "on"
			existingMessage := r.FormValue(prefix+".existing") == "true"
			if !existingMessage && id == "" && strings.TrimSpace(title) == "" && strings.TrimSpace(messageText) == "" && startValue == "" && endValue == "" && !dismissible && !deleteMessage {
				continue
			}
			message := config.AnnouncementMessage{ID: id, Type: r.FormValue(prefix + ".type"), Title: title, Message: messageText, Start: startValue, End: endValue, Dismissible: dismissible}
			if !strings.Contains(message.Start, "T") || !strings.HasSuffix(message.Start, "Z") {
				message.Start += ":00Z"
			}
			if !strings.Contains(message.End, "T") || !strings.HasSuffix(message.End, "Z") {
				message.End += ":00Z"
			}
			if !deleteMessage {
				next.Messages = append(next.Messages, message)
			}
		}
	}
	if err := next.Validate(); err != nil {
		if isAPI {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		} else {
			rt.renderAdminAnnouncementsError(w, r, next, http.StatusUnprocessableEntity, err.Error())
		}
		return
	}
	previous := rt.cfg.Web.Announcements
	rt.cfg.Web.Announcements = next
	if err := rt.cfg.SaveWebArea(); err != nil {
		rt.cfg.Web.Announcements = previous
		if isAPI {
			respondError(w, http.StatusInternalServerError, "could not save announcements")
		} else {
			rt.renderAdminAnnouncementsError(w, r, next, http.StatusInternalServerError, "Could not save announcements.")
		}
		return
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource("", "config.updated", "web.announcements", "web", map[string]interface{}{"count": len(next.Messages)})
	}
	if isAPI {
		respondJSON(w, http.StatusOK, map[string]any{"web": map[string]any{"announcements": next}})
		return
	}
	if addAnother {
		http.Redirect(w, r, adminPageBase(rt)+"/announcements?add=1&saved=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/announcements?saved=1", http.StatusSeeOther)
}

func announcementFormIndices(values url.Values) []int {
	indices := make([]int, 0)
	seen := make(map[int]struct{})
	for key := range values {
		if !strings.HasPrefix(key, "messages[") {
			continue
		}
		closeBracket := strings.IndexByte(key, ']')
		if closeBracket < len("messages[") || closeBracket+1 >= len(key) || key[closeBracket+1] != '.' {
			continue
		}
		index, err := strconv.Atoi(key[len("messages["):closeBracket])
		if err != nil || index < 0 {
			continue
		}
		if _, exists := seen[index]; exists {
			continue
		}
		seen[index] = struct{}{}
		indices = append(indices, index)
	}
	sort.Ints(indices)
	return indices
}

func (rt *Router) renderAdminAnnouncementsError(w http.ResponseWriter, r *http.Request, announcements config.AnnouncementConfig, status int, message string) {
	announcements.Messages = append([]config.AnnouncementMessage(nil), announcements.Messages...)
	if r.FormValue("action") == "add" || len(announcements.Messages) == 0 {
		announcements.Messages = append(announcements.Messages, config.AnnouncementMessage{Type: "info"})
	}
	data := announcementPageData{BaseTemplateData: newBaseData(rt, r), Announcements: announcements}
	data.MetaTitle = data.T("admin.announcements.title")
	data.ActiveNav = "announcements"
	data.FlashError = message
	renderTemplateStatus(w, "admin_announcements", data, status)
}

func (rt *Router) getAdminAnnouncementsAPI(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{"web": map[string]any{"announcements": rt.cfg.Web.Announcements}})
}

func (rt *Router) dismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	id := r.FormValue("id")
	if !config.ValidAnnouncementID(id) {
		http.NotFound(w, r)
		return
	}
	var selected *config.AnnouncementMessage
	for i := range rt.cfg.Web.Announcements.Messages {
		if rt.cfg.Web.Announcements.Messages[i].ID == id && rt.cfg.Web.Announcements.Messages[i].Dismissible {
			selected = &rt.cfg.Web.Announcements.Messages[i]
			break
		}
	}
	if selected == nil {
		http.NotFound(w, r)
		return
	}
	knownIDs := map[string]bool{}
	for _, item := range rt.cfg.Web.Announcements.Messages {
		if item.Dismissible && config.ValidAnnouncementID(item.ID) {
			knownIDs[item.ID] = true
		}
	}
	ids := map[string]bool{}
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		for _, value := range strings.Split(cookie.Value, ",") {
			if knownIDs[value] {
				ids[value] = true
			}
		}
	}
	ids[id] = true
	values := make([]string, 0, len(ids))
	for value := range ids {
		values = append(values, value)
	}
	sort.Strings(values)
	http.SetCookie(w, &http.Cookie{Name: "dismissed_announcements", Value: strings.Join(values, ","), Path: "/", Expires: time.Now().AddDate(1, 0, 0), MaxAge: 31536000, Secure: server.IsSecureRequest(r), HttpOnly: true, SameSite: http.SameSiteLaxMode})
	referrer := "/"
	if parsed, err := url.Parse(r.Referer()); err == nil && parsed.IsAbs() && strings.EqualFold(parsed.Host, r.Host) && parsed.User == nil {
		referrer = parsed.RequestURI()
	}
	http.Redirect(w, r, referrer, http.StatusSeeOther)
}
