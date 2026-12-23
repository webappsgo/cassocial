package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) getAdminContactSettingsAPI(w http.ResponseWriter, r *http.Request) {
	contact := rt.cfg.Server.Pages.Contact
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"enabled": contact.Enabled, "recipient_email": rt.cfg.Server.Contact.General.Email,
		"captcha": contact.Captcha, "success_message": contact.SuccessMessage,
	}})
}

func (rt *Router) patchAdminContactSettingsAPI(w http.ResponseWriter, r *http.Request) {
	var update struct {
		Enabled        *bool   `json:"enabled"`
		RecipientEmail *string `json:"recipient_email"`
		Captcha        *string `json:"captcha"`
		SuccessMessage *string `json:"success_message"`
	}
	if err := decodePageContentJSON(w, r, &update); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid contact settings")
		return
	}
	if update.RecipientEmail != nil {
		address := strings.TrimSpace(*update.RecipientEmail)
		if address != "" {
			parsed, err := mail.ParseAddress(address)
			if err != nil || parsed.Address != address {
				respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "recipient_email must be a valid email address")
				return
			}
		}
		update.RecipientEmail = &address
	}
	if update.Captcha != nil && *update.Captcha != "simple" && *update.Captcha != "recaptcha" && *update.Captcha != "hcaptcha" {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "captcha must be simple, recaptcha or hcaptcha")
		return
	}
	if update.SuccessMessage != nil && len([]rune(*update.SuccessMessage)) > 1000 {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "success_message must be at most 1000 characters")
		return
	}
	old := rt.cfg.Server.Pages.Contact
	oldRecipient := rt.cfg.Server.Contact.General.Email
	changes := []struct {
		path  []string
		value any
		apply func()
	}{
		{[]string{"server", "pages", "contact", "enabled"}, update.Enabled, func() {
			if update.Enabled != nil {
				rt.cfg.Server.Pages.Contact.Enabled = *update.Enabled
			}
		}},
		{[]string{"server", "contact", "general", "email"}, update.RecipientEmail, func() {
			if update.RecipientEmail != nil {
				rt.cfg.Server.Contact.General.Email = *update.RecipientEmail
			}
		}},
		{[]string{"server", "pages", "contact", "captcha"}, update.Captcha, func() {
			if update.Captcha != nil {
				rt.cfg.Server.Pages.Contact.Captcha = *update.Captcha
			}
		}},
		{[]string{"server", "pages", "contact", "success_message"}, update.SuccessMessage, func() {
			if update.SuccessMessage != nil {
				rt.cfg.Server.Pages.Contact.SuccessMessage = *update.SuccessMessage
			}
		}},
	}
	for _, change := range changes {
		if change.value == nil {
			continue
		}
		if err := rt.cfg.WriteConfigPath(change.path, dereferenceSetting(change.value), false); err != nil {
			rt.cfg.Server.Pages.Contact = old
			rt.cfg.Server.Contact.General.Email = oldRecipient
			respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", fmt.Sprintf("could not save contact settings: %v", err))
			return
		}
		change.apply()
	}
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "pages.contact.updated", "server.pages.contact", "api", nil)
	}
	rt.getAdminContactSettingsAPI(w, r)
}

func dereferenceSetting(value any) any {
	switch typed := value.(type) {
	case *bool:
		return *typed
	case *string:
		return *typed
	default:
		return value
	}
}

func (rt *Router) serveAdminContactSettings(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.pages.contact")
	base.ActiveNav = "pages/contact"
	data := rt.adminContactSettingsData(r)
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = base.T("admin.pages.saved")
	} else if r.URL.Query().Get("test") == "sent" {
		data.FlashSuccess = base.T("admin.pages.contact.test_sent")
	}
	renderTemplate(w, "admin_contact_settings", data)
}

func (rt *Router) adminContactSettingsData(r *http.Request) adminContactSettingsData {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.pages.contact")
	base.ActiveNav = "pages/contact"
	return adminContactSettingsData{BaseTemplateData: base, ContactEnabled: rt.cfg.Server.Pages.Contact.Enabled, RecipientEmail: rt.cfg.Server.Contact.General.Email, Captcha: rt.cfg.Server.Pages.Contact.Captcha, SuccessMessage: rt.cfg.Server.Pages.Contact.SuccessMessage}
}

type adminContactSettingsData struct {
	BaseTemplateData
	ContactEnabled bool
	RecipientEmail string
	Captcha        string
	SuccessMessage string
}

func (rt *Router) updateAdminContactSettings(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("action") == "test" {
		contact := rt.cfg.Server.Contact.General.Email
		if contact == "" {
			contact = rt.cfg.Server.Contact.Admin.Email
		}
		if contact == "" || rt.authHandlers == nil || rt.authHandlers.mailer == nil {
			data := rt.adminContactSettingsData(r)
			data.FlashError = data.T("admin.pages.contact.test_failed")
			renderTemplateStatus(w, "admin_contact_settings", data, http.StatusServiceUnavailable)
			return
		}
		language := rt.i18n.DetectLanguage(r)
		subject := "Test Email - " + rt.cfg.Cassocial.SiteName
		body := rt.i18n.Translate("email.contact_test.body", language)
		if err := rt.authHandlers.mailer.SendPlain(contact, "", subject, body); err != nil {
			data := rt.adminContactSettingsData(r)
			data.FlashError = data.T("admin.pages.contact.test_failed")
			renderTemplateStatus(w, "admin_contact_settings", data, http.StatusBadGateway)
			return
		}
		http.Redirect(w, r, adminPageBase(rt)+"/pages/contact?test=sent", http.StatusSeeOther)
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"enabled":         r.FormValue("enabled") == "true" || r.FormValue("enabled") == "on",
		"recipient_email": r.FormValue("recipient_email"),
		"captcha":         r.FormValue("captcha"),
		"success_message": r.FormValue("success_message"),
	})
	apiRequest := r.Clone(r.Context())
	apiRequest.Body = io.NopCloser(strings.NewReader(string(payload)))
	apiRequest.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.patchAdminContactSettingsAPI(response, apiRequest)
	if response.Code >= 200 && response.Code < 300 {
		http.Redirect(w, r, adminPageBase(rt)+"/pages/contact?saved=1", http.StatusSeeOther)
		return
	}
	data := rt.adminContactSettingsData(r)
	data.FlashError = data.T("admin.pages.save_failed")
	renderTemplateStatus(w, "admin_contact_settings", data, response.Code)
}
