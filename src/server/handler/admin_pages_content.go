package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type adminPagesIndexData struct{ BaseTemplateData }

type adminPageContentData struct {
	BaseTemplateData
	PageName    string
	PageKey     string
	Content     string
	PreviewHTML template.HTML
	Previewed   bool
}

func (rt *Router) serveAdminPages(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.pages.title")
	base.ActiveNav = "pages"
	renderTemplate(w, "admin_pages", adminPagesIndexData{BaseTemplateData: base})
}

func (rt *Router) serveAdminPageContent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("page")
	if !editablePageName(name) {
		http.NotFound(w, r)
		return
	}
	data := rt.adminPageContentData(r, name)
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.pages.saved")
	}
	renderTemplate(w, "admin_page_content", data)
}

func (rt *Router) updateAdminPageContent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("page")
	if !editablePageName(name) {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 257*1024)
	if err := r.ParseForm(); err != nil {
		rt.renderAdminPageContentError(w, r, name, "", http.StatusBadRequest, "admin.pages.invalid")
		return
	}
	content := r.FormValue("content")
	if len(content) > 256*1024 {
		rt.renderAdminPageContentError(w, r, name, content, http.StatusBadRequest, "admin.pages.too_large")
		return
	}
	if r.FormValue("action") == "preview" {
		data := rt.adminPageContentData(r, name)
		data.Content = content
		data.PreviewHTML = rt.renderOperatorHTML(r, name, config.PageContentConfig{Format: "md", Body: content})
		data.Previewed = true
		renderTemplate(w, "admin_page_content", data)
		return
	}
	previous, _ := rt.pageContentConfig(name)
	if r.FormValue("action") == "reset" {
		rt.setPageContentConfig(name, config.PageContentConfig{})
	} else {
		rt.setPageContentConfig(name, config.PageContentConfig{Format: "md", Body: content})
	}
	if err := rt.savePageContentArea(name); err != nil {
		rt.setPageContentConfig(name, previous)
		rt.renderAdminPageContentError(w, r, name, content, http.StatusInternalServerError, "admin.pages.save_failed")
		return
	}
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "pages."+name+".updated", "server.branding.content."+name, "web", nil)
	}
	http.Redirect(w, r, adminPageBase(rt)+"/pages/"+name+"?saved=1", http.StatusSeeOther)
}

func (rt *Router) adminPageContentData(r *http.Request, name string) adminPageContentData {
	base := newBaseData(rt, r)
	key := "admin.pages." + name
	if name == "help" {
		key = "admin.pages.help.title"
	}
	base.MetaTitle = base.T(key)
	base.ActiveNav = "pages/" + name
	entry, _ := rt.pageContentConfig(name)
	content, _ := localizedFooterBody(entry.Body, rt.i18n.DetectLanguage(r))
	return adminPageContentData{BaseTemplateData: base, PageName: name, PageKey: key, Content: content}
}

func (rt *Router) renderAdminPageContentError(w http.ResponseWriter, r *http.Request, name, content string, status int, key string) {
	data := rt.adminPageContentData(r, name)
	data.Content = content
	data.FlashError = data.T(key)
	renderTemplateStatus(w, "admin_page_content", data, status)
}

func editablePageName(name string) bool {
	return name == "about" || name == "privacy" || name == "terms" || name == "help"
}

func (rt *Router) pageContentConfig(name string) (config.PageContentConfig, bool) {
	switch name {
	case "about":
		return rt.cfg.Server.Branding.Content.About, true
	case "privacy":
		return rt.cfg.Server.Branding.Content.Privacy, true
	case "terms":
		return rt.cfg.Server.Branding.Content.Terms, true
	case "help":
		return config.PageContentConfig{Format: "md", Body: rt.cfg.Server.Pages.Help.Content}, true
	default:
		return config.PageContentConfig{}, false
	}
}

func (rt *Router) pageContentSource(r *http.Request, name string) (string, string, bool) {
	entry, ok := rt.pageContentConfig(name)
	if !ok || entry.Body == nil {
		return "", "", false
	}
	content, ok := localizedFooterBody(entry.Body, rt.i18n.DetectLanguage(r))
	if !ok || strings.TrimSpace(content) == "" || len(content) > 256*1024 {
		return "", "", false
	}
	format := entry.Format
	if format == "" {
		format = "md"
	}
	switch format {
	case "md":
		format = "markdown"
	case "txt":
		format = "text"
	case "html":
	default:
		return "", "", false
	}
	for name, value := range rt.footerVariables(r) {
		content = strings.ReplaceAll(content, "{"+name+"}", value)
	}
	return content, format, true
}

func (rt *Router) setPageContentConfig(name string, entry config.PageContentConfig) {
	switch name {
	case "about":
		rt.cfg.Server.Branding.Content.About = entry
	case "privacy":
		rt.cfg.Server.Branding.Content.Privacy = entry
	case "terms":
		rt.cfg.Server.Branding.Content.Terms = entry
	case "help":
		rt.cfg.Server.Pages.Help.Content = localizedBodyDefault(entry.Body)
	}
}

func (rt *Router) savePageContentArea(name string) error {
	keyPath := []string{"server", "branding", "content", name}
	var value any
	entry, ok := rt.pageContentConfig(name)
	if !ok {
		return fmt.Errorf("unknown page %q", name)
	}
	remove := entry.Body == nil
	if name == "help" {
		keyPath = []string{"server", "pages", "help", "content"}
		value = rt.cfg.Server.Pages.Help.Content
		remove = value == ""
	} else {
		value = entry
	}
	return rt.cfg.WriteConfigPath(keyPath, value, remove)
}

func (rt *Router) getAdminPagesAPI(w http.ResponseWriter, r *http.Request) {
	content := map[string]any{}
	for _, name := range []string{"about", "privacy", "terms", "help"} {
		entry, _ := rt.pageContentConfig(name)
		body, _ := localizedFooterBody(entry.Body, rt.i18n.DetectLanguage(r))
		format := entry.Format
		if format == "" {
			format = "md"
		}
		content[name] = map[string]string{"content": body, "format": format}
	}
	contact := rt.cfg.Server.Pages.Contact
	content["contact"] = map[string]any{"enabled": contact.Enabled, "recipient_email": rt.cfg.Server.Contact.General.Email, "captcha": contact.Captcha, "success_message": contact.SuccessMessage}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"pages": content}})
}

func (rt *Router) getAdminPageContentAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("page")
	entry, ok := rt.pageContentConfig(name)
	if !ok {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "page not found")
		return
	}
	body, _ := localizedFooterBody(entry.Body, rt.i18n.DetectLanguage(r))
	format := entry.Format
	if format == "" {
		format = "md"
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": body, "format": format}})
}

func (rt *Router) patchAdminPageContentAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("page")
	if !editablePageName(name) {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "page not found")
		return
	}
	var payload struct {
		Content any
		Format  string
	}
	if err := decodePageContentJSON(w, r, &payload); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid page content")
		return
	}
	entry, err := validatePageContentForName(name, payload.Content, payload.Format)
	if err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	previous, _ := rt.pageContentConfig(name)
	rt.setPageContentConfig(name, entry)
	if err := rt.savePageContentArea(name); err != nil {
		rt.setPageContentConfig(name, previous)
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not save page content")
		return
	}
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "pages."+name+".updated", "server.branding.content."+name, "api", nil)
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": localizedBodyDefault(entry.Body), "format": entry.Format}})
}

func (rt *Router) deleteAdminPageContentAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("page")
	if !editablePageName(name) {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "page not found")
		return
	}
	previous, _ := rt.pageContentConfig(name)
	rt.setPageContentConfig(name, config.PageContentConfig{})
	if err := rt.savePageContentArea(name); err != nil {
		rt.setPageContentConfig(name, previous)
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not reset page content")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"reset": name}})
}

func (rt *Router) previewAdminPageContentAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("page")
	if !editablePageName(name) {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "page not found")
		return
	}
	var payload struct {
		Content any
		Format  string
	}
	if err := decodePageContentJSON(w, r, &payload); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid page content")
		return
	}
	entry, err := validatePageContentForName(name, payload.Content, payload.Format)
	if err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	preview := rt.renderOperatorHTML(r, name, entry)
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"html": string(preview)}})
}

func validatePageContentForName(name string, body any, format string) (config.PageContentConfig, error) {
	entry, err := validatePageContent(body, format)
	if err != nil {
		return config.PageContentConfig{}, err
	}
	if name == "help" && entry.Format != "md" {
		return config.PageContentConfig{}, errors.New("help content must use Markdown")
	}
	if name == "help" {
		if _, ok := body.(string); !ok {
			return config.PageContentConfig{}, errors.New("help content must be a single string")
		}
	}
	return entry, nil
}

func decodePageContentJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func validatePageContent(body any, format string) (config.PageContentConfig, error) {
	if format == "" {
		format = "md"
	}
	if format != "md" && format != "html" && format != "txt" {
		return config.PageContentConfig{}, errors.New("format must be md, html or txt")
	}
	if err := validateLocalizedPageBody(body); err != nil {
		return config.PageContentConfig{}, err
	}
	return config.PageContentConfig{Format: format, Body: body}, nil
}

func validateLocalizedPageBody(body any) error {
	if text, ok := body.(string); ok {
		if len(text) > 256*1024 {
			return errors.New("content exceeds 256 KiB")
		}
		return nil
	}
	translations, ok := body.(map[string]any)
	if !ok || len(translations) == 0 {
		return errors.New("content must be a string or a language map")
	}
	for language, value := range translations {
		text, ok := value.(string)
		if !ok || language == "" || len(text) > 256*1024 {
			return fmt.Errorf("content language %q must contain a string no larger than 256 KiB", language)
		}
	}
	return nil
}

func localizedBodyDefault(body any) string {
	text, _ := localizedFooterBody(body, "default")
	return strings.TrimSpace(text)
}
