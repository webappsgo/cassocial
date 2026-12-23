package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/server"
	appservice "github.com/webappsgo/cassocial/src/service"
)

type editableEmailTemplate struct {
	Name       string   `json:"name"`
	Content    string   `json:"body"`
	Variables  []string `json:"variables"`
	Customized bool     `json:"customized"`
}

type adminEmailTemplatesData struct {
	BaseTemplateData
	Templates []editableEmailTemplate
	ErrorText string
}

func (rt *Router) adminEmailTemplatePageHandler(action string) http.HandlerFunc {
	switch action {
	case "page":
		return rt.serveAdminEmailTemplates
	case "save":
		return rt.saveAdminEmailTemplate
	case "reset":
		return rt.resetAdminEmailTemplate
	default:
		return http.NotFound
	}
}

func (rt *Router) adminEmailTemplateAPIHandler(action string) http.HandlerFunc {
	switch action {
	case "list":
		return rt.listAdminEmailTemplatesAPI
	case "get":
		return rt.getAdminEmailTemplateAPI
	case "update":
		return rt.updateAdminEmailTemplateAPI
	case "reset":
		return rt.resetAdminEmailTemplateAPI
	case "preview":
		return rt.previewAdminEmailTemplateAPI
	case "test":
		return rt.testAdminEmailTemplateAPI
	default:
		return http.NotFound
	}
}

var maintenanceEmailTemplateVariables = map[string][]string{
	"maintenance_entered":    {"app_name", "reason", "since"},
	"self_healing_exhausted": {"app_name", "reason", "attempts", "since"},
	"maintenance_recovered":  {"app_name", "cause", "recovered_at", "status"},
	"username_reminder":      {"app_name", "username"},
}

func (rt *Router) serveAdminEmailTemplates(w http.ResponseWriter, r *http.Request) {
	data, err := rt.adminEmailTemplatesData(r, "", "")
	if err != nil {
		http.Error(w, "Email templates are unavailable", http.StatusInternalServerError)
		return
	}
	data.MetaTitle = data.T("admin.email_templates.title")
	data.ActiveNav = "email"
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.email_templates.saved")
	}
	if r.URL.Query().Get("reset") == "1" {
		data.FlashSuccess = data.T("admin.email_templates.reset_done")
	}
	renderTemplate(w, "admin_email_templates", data)
}

func (rt *Router) saveAdminEmailTemplate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	variables, ok := maintenanceEmailTemplateVariables[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if err := r.ParseForm(); err != nil {
		rt.renderAdminEmailTemplateError(w, r, name, "", http.StatusBadRequest)
		return
	}
	content := r.FormValue("content")
	if len(strings.TrimSpace(content)) == 0 || len(content) > 64*1024 {
		rt.renderAdminEmailTemplateError(w, r, name, content, http.StatusBadRequest)
		return
	}
	values := make(map[string]string, len(variables))
	for _, variable := range variables {
		values[variable] = "n/a"
	}
	if _, err := appservice.RenderEmailText(content, values); err != nil {
		rt.renderAdminEmailTemplateError(w, r, name, content, http.StatusBadRequest)
		return
	}
	path, err := rt.emailTemplatePath(name)
	if err != nil {
		rt.renderAdminEmailTemplateError(w, r, name, content, http.StatusServiceUnavailable)
		return
	}
	if err := writePrivateEmailTemplate(path, []byte(content)); err != nil {
		rt.renderAdminEmailTemplateError(w, r, name, content, http.StatusInternalServerError)
		return
	}
	rt.auditEmailTemplateChange(r, name, "updated")
	http.Redirect(w, r, rt.adminBasePath()+"/email/templates?saved=1", http.StatusSeeOther)
}

func (rt *Router) resetAdminEmailTemplate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := maintenanceEmailTemplateVariables[name]; !ok {
		http.NotFound(w, r)
		return
	}
	path, err := rt.emailTemplatePath(name)
	if err != nil {
		rt.renderAdminEmailTemplateError(w, r, name, "", http.StatusServiceUnavailable)
		return
	}
	if err := removePrivateEmailTemplate(path); err != nil {
		rt.renderAdminEmailTemplateError(w, r, name, "", http.StatusInternalServerError)
		return
	}
	rt.auditEmailTemplateChange(r, name, "reset")
	http.Redirect(w, r, rt.adminBasePath()+"/email/templates?reset=1", http.StatusSeeOther)
}

func (rt *Router) listAdminEmailTemplatesAPI(w http.ResponseWriter, r *http.Request) {
	data, err := rt.adminEmailTemplatesData(r, "", "")
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, "email templates are unavailable")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"templates": data.Templates})
}

func (rt *Router) getAdminEmailTemplateAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := maintenanceEmailTemplateVariables[name]; !ok {
		respondError(w, http.StatusNotFound, "email template not found")
		return
	}
	data, err := rt.adminEmailTemplatesData(r, "", "")
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, "email templates are unavailable")
		return
	}
	for _, item := range data.Templates {
		if item.Name == name {
			respondJSON(w, http.StatusOK, item)
			return
		}
	}
	respondError(w, http.StatusNotFound, "email template not found")
}

func (rt *Router) updateAdminEmailTemplateAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := maintenanceEmailTemplateVariables[name]; !ok {
		respondError(w, http.StatusNotFound, "email template not found")
		return
	}
	input, err := decodeEmailTemplateInput(w, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid email template request")
		return
	}
	if err := rt.saveEmailTemplate(name, input.Body); err != nil {
		respondError(w, http.StatusUnprocessableEntity, "email template is empty or contains an invalid variable")
		return
	}
	rt.auditEmailTemplateChange(r, name, "updated")
	respondJSON(w, http.StatusOK, map[string]any{"name": name, "saved": true})
}

func (rt *Router) resetAdminEmailTemplateAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := maintenanceEmailTemplateVariables[name]; !ok {
		respondError(w, http.StatusNotFound, "email template not found")
		return
	}
	path, err := rt.emailTemplatePath(name)
	if err != nil || removePrivateEmailTemplate(path) != nil {
		respondError(w, http.StatusInternalServerError, "email template could not be reset")
		return
	}
	rt.auditEmailTemplateChange(r, name, "reset")
	respondJSON(w, http.StatusOK, map[string]any{"name": name, "reset": true})
}

func (rt *Router) previewAdminEmailTemplateAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	variables, ok := maintenanceEmailTemplateVariables[name]
	if !ok {
		respondError(w, http.StatusNotFound, "email template not found")
		return
	}
	input, err := decodeEmailTemplateInput(w, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid email template request")
		return
	}
	if input.Body == "" {
		input.Body, err = rt.currentEmailTemplateText(name)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "email template is unavailable")
			return
		}
	}
	rendered, err := renderMaintenanceTemplate(name, input.Body, variables)
	if err != nil {
		respondError(w, http.StatusUnprocessableEntity, "email template contains an invalid variable")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"name": name, "body": rendered})
}

func (rt *Router) testAdminEmailTemplateAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	variables, ok := maintenanceEmailTemplateVariables[name]
	if !ok {
		respondError(w, http.StatusNotFound, "email template not found")
		return
	}
	var input struct {
		To      string `json:"to"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil {
		respondError(w, http.StatusBadRequest, "invalid email template test request")
		return
	}
	address, err := mail.ParseAddress(input.To)
	if err != nil || address.Address != input.To || strings.TrimSpace(input.To) != input.To {
		respondError(w, http.StatusUnprocessableEntity, "to must be one valid email address")
		return
	}
	if rt.authHandlers == nil || rt.authHandlers.mailer == nil || !rt.authHandlers.mailer.IsEnabled() {
		respondError(w, http.StatusServiceUnavailable, "SMTP is unavailable")
		return
	}
	if input.Body == "" {
		input.Body, err = rt.currentEmailTemplateText(name)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "email template is unavailable")
			return
		}
	}
	body, err := renderMaintenanceTemplate(name, input.Body, variables)
	if err != nil {
		respondError(w, http.StatusUnprocessableEntity, "email template contains an invalid variable")
		return
	}
	if strings.ContainsAny(input.Subject, "\r\n") || len(input.Subject) > 200 {
		respondError(w, http.StatusUnprocessableEntity, "subject is invalid")
		return
	}
	if strings.TrimSpace(input.Subject) == "" {
		appName := rt.cfg.Server.Branding.Title
		if strings.TrimSpace(appName) == "" {
			appName = "Cassocial"
		}
		input.Subject = maintenanceEmailSubject(name, appName, rt.cfg.Server.I18N.DefaultLanguage)
	}
	subject := "[TEST] " + input.Subject
	if err := rt.authHandlers.mailer.SendPlainText([]string{input.To}, subject, body); err != nil {
		respondError(w, http.StatusServiceUnavailable, "test email delivery failed")
		return
	}
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "email.template_test", "template.email."+name, "api", nil)
	}
	respondJSON(w, http.StatusOK, map[string]any{"sent_to": input.To, "template": name, "subject": subject})
}

type emailTemplateInput struct {
	Body string `json:"body"`
}

func decodeEmailTemplateInput(w http.ResponseWriter, r *http.Request) (emailTemplateInput, error) {
	var input emailTemplateInput
	if err := decodeJSONBody(w, r, &input); err != nil {
		return input, err
	}
	if strings.TrimSpace(input.Body) == "" || len(input.Body) > 64*1024 {
		return input, errors.New("email template body is empty or too large")
	}
	return input, nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("request body contains trailing data")
	}
	return nil
}

var maintenanceEmailSubjectKeys = map[string]string{
	"maintenance_entered":    "maintenance.email.entered_subject",
	"self_healing_exhausted": "maintenance.email.exhausted_subject",
	"maintenance_recovered":  "maintenance.email.recovered_subject",
	"username_reminder":      "email.username_reminder.subject",
}

func maintenanceEmailSubject(name, appName, language string) string {
	key, ok := maintenanceEmailSubjectKeys[name]
	if !ok {
		return "Test Email - " + appName
	}
	subject := commonI18n.Translate(language, key)
	if subject == key {
		subject = "Test Email - {app_name}"
	}
	rendered, err := appservice.RenderEmailText(subject, map[string]string{"app_name": appName})
	if err != nil {
		return "Test Email - " + appName
	}
	return rendered
}

func renderMaintenanceTemplate(name, body string, variables []string) (string, error) {
	values := make(map[string]string, len(variables))
	for _, variable := range variables {
		values[variable] = "sample"
	}
	return appservice.RenderEmailText(body, values)
}

func (rt *Router) saveEmailTemplate(name, body string) error {
	variables, ok := maintenanceEmailTemplateVariables[name]
	if !ok || strings.TrimSpace(body) == "" || len(body) > 64*1024 {
		return errors.New("invalid email template")
	}
	if _, err := renderMaintenanceTemplate(name, body, variables); err != nil {
		return err
	}
	path, err := rt.emailTemplatePath(name)
	if err != nil {
		return err
	}
	return writePrivateEmailTemplate(path, []byte(body))
}

func (rt *Router) adminEmailTemplatesData(r *http.Request, selected, replacement string) (adminEmailTemplatesData, error) {
	data := adminEmailTemplatesData{BaseTemplateData: newBaseData(rt, r)}
	names := make([]string, 0, len(maintenanceEmailTemplateVariables))
	for name := range maintenanceEmailTemplateVariables {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		defaultBody, err := embeddedEmailTemplate(name)
		if err != nil {
			return data, err
		}
		item := editableEmailTemplate{Name: name, Content: defaultBody, Variables: maintenanceEmailTemplateVariables[name]}
		path, err := rt.emailTemplatePath(name)
		if err != nil {
			return data, err
		}
		custom, exists, err := readPrivateEmailTemplate(path)
		if err != nil {
			return data, err
		}
		if exists {
			item.Content = string(custom)
			item.Customized = true
		}
		if name == selected {
			item.Content = replacement
		}
		data.Templates = append(data.Templates, item)
	}
	return data, nil
}

func (rt *Router) currentEmailTemplateText(name string) (string, error) {
	path, err := rt.emailTemplatePath(name)
	if err != nil {
		return "", err
	}
	custom, exists, err := readPrivateEmailTemplate(path)
	if err != nil {
		return "", err
	}
	if exists {
		return string(custom), nil
	}
	return embeddedEmailTemplate(name)
}

func (rt *Router) customEmailTemplateText(name string) (string, error) {
	path, err := rt.emailTemplatePath(name)
	if err != nil {
		return "", err
	}
	content, exists, err := readPrivateEmailTemplate(path)
	if err != nil || !exists {
		return "", err
	}
	return string(content), nil
}

func (rt *Router) emailTemplatePath(name string) (string, error) {
	if _, ok := maintenanceEmailTemplateVariables[name]; !ok || rt.cfg == nil || strings.TrimSpace(rt.cfg.ConfigDir) == "" {
		return "", fmt.Errorf("email template configuration directory is unavailable")
	}
	return filepath.Join(rt.cfg.ConfigDir, "template", "email", name+".txt"), nil
}

func embeddedEmailTemplate(name string) (string, error) {
	if _, ok := maintenanceEmailTemplateVariables[name]; !ok {
		return "", fs.ErrNotExist
	}
	content, err := fs.ReadFile(server.TemplateFS, "template/email/"+name+".txt")
	if err != nil {
		return "", err
	}
	return string(content), nil
}

func writePrivateEmailTemplate(path string, content []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	for _, candidate := range []string{filepath.Dir(directory), directory} {
		info, err := os.Lstat(candidate)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("email template directory is not a real directory")
		}
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".email-template-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func readPrivateEmailTemplate(path string) ([]byte, bool, error) {
	before, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !before.Mode().IsRegular() {
		return nil, false, fmt.Errorf("email template override is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	after, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, false, err
	}
	if !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		return nil, false, fmt.Errorf("email template override changed while opening")
	}
	content, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	closeErr := file.Close()
	if err != nil {
		return nil, false, err
	}
	if closeErr != nil {
		return nil, false, closeErr
	}
	if len(content) > 64*1024 {
		return nil, false, fmt.Errorf("email template override exceeds size limit")
	}
	return content, true, nil
}

func removePrivateEmailTemplate(path string) error {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (rt *Router) renderAdminEmailTemplateError(w http.ResponseWriter, r *http.Request, selected, replacement string, status int) {
	data, err := rt.adminEmailTemplatesData(r, selected, replacement)
	if err != nil {
		http.Error(w, "Email templates are unavailable", http.StatusInternalServerError)
		return
	}
	data.MetaTitle = data.T("admin.email_templates.title")
	data.ActiveNav = "email"
	data.FlashError = data.T("admin.email_templates.invalid")
	renderTemplateStatus(w, "admin_email_templates", data, status)
}

func (rt *Router) auditEmailTemplateChange(r *http.Request, name, action string) {
	if rt.logger == nil {
		return
	}
	adminID, _ := server.GetUserIDFromContext(r.Context())
	rt.logger.LogAuditSource(adminID, "email.template."+name+"."+action, "template.email."+name, "web", nil)
}
