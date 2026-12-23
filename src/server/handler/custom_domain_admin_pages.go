package handler

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminCustomDomainsPageData struct {
	BaseTemplateData
	Domains     []store.CustomDomain
	Page        int
	Limit       int
	PreviousURL string
	NextURL     string
	Deleted     bool
}

type adminCustomDomainPageData struct {
	BaseTemplateData
	Domain           *store.CustomDomain
	Error            string
	Saved            string
	SSLExpiryDisplay string
	SSLExpiryISO     string
	CreatedAtDisplay string
	CreatedAtISO     string
}

func (rt *Router) serveAdminCustomDomains(w http.ResponseWriter, r *http.Request) {
	page := 1
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		page = value
	}
	const limit = 50
	domains, err := rt.db.ListCustomDomains(limit, (page-1)*limit)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.custom_domains.title")
	base.ActiveNav = "domains"
	pageData := adminCustomDomainsPageData{BaseTemplateData: base, Domains: domains, Page: page, Limit: limit, Deleted: r.URL.Query().Get("deleted") == "1"}
	if page > 1 {
		pageData.PreviousURL = rt.adminBasePath() + "/domains?page=" + strconv.Itoa(page-1)
	}
	if len(domains) == limit {
		pageData.NextURL = rt.adminBasePath() + "/domains?page=" + strconv.Itoa(page+1)
	}
	renderTemplate(w, "admin_custom_domains", pageData)
}

func (rt *Router) serveAdminCustomDomain(w http.ResponseWriter, r *http.Request) {
	domain, ok := rt.adminCustomDomain(w, r)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = domain.Domain
	base.ActiveNav = "domains"
	data := adminCustomDomainPageData{BaseTemplateData: base, Domain: domain, Error: r.URL.Query().Get("error"), Saved: r.URL.Query().Get("saved")}
	createdAt := time.Unix(domain.CreatedAt, 0)
	data.CreatedAtISO = createdAt.UTC().Format(time.RFC3339)
	data.CreatedAtDisplay = formatTemplateTime(createdAt, base.AdminDateFormat, base.AdminTimeFormat, base.Lang, templateZone(base), base.T)
	if domain.SSLExpiresAt.Valid {
		expiresAt := time.Unix(domain.SSLExpiresAt.Int64, 0)
		data.SSLExpiryISO = expiresAt.UTC().Format(time.RFC3339)
		data.SSLExpiryDisplay = formatTemplateTime(expiresAt, base.AdminDateFormat, base.AdminTimeFormat, base.Lang, templateZone(base), base.T)
	}
	renderTemplate(w, "admin_custom_domain", data)
}

func (rt *Router) suspendAdminCustomDomain(w http.ResponseWriter, r *http.Request) {
	rt.setAdminCustomDomainStatus(w, r, "suspended")
}

func (rt *Router) unsuspendAdminCustomDomain(w http.ResponseWriter, r *http.Request) {
	rt.setAdminCustomDomainStatus(w, r, "active")
}

func (rt *Router) setAdminCustomDomainStatus(w http.ResponseWriter, r *http.Request, status string) {
	domain, ok := rt.adminCustomDomain(w, r)
	if !ok {
		return
	}
	if !parseAdminCustomDomainForm(w, r, map[string]bool{"reason": true}) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(r.PostForm.Get("reason"))
	if status == "suspended" && (reason == "" || len(reason) > 500) {
		http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?error=reason", http.StatusSeeOther)
		return
	}
	actorID, exists := server.GetUserIDFromContext(r.Context())
	if !exists {
		rt.renderHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	if err := rt.db.SetCustomDomainStatus(r.Context(), domain.ID, status, reason, actorID, time.Now().UTC()); err != nil {
		http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?error=update", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?saved="+url.QueryEscape(status), http.StatusSeeOther)
}

func (rt *Router) deleteAdminCustomDomain(w http.ResponseWriter, r *http.Request) {
	domain, ok := rt.adminCustomDomain(w, r)
	if !ok {
		return
	}
	if !parseAdminCustomDomainForm(w, r, map[string]bool{"confirm": true}) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("confirm") != adminCustomDomainName(domain) {
		http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?error=confirmation", http.StatusSeeOther)
		return
	}
	actorID, exists := server.GetUserIDFromContext(r.Context())
	if !exists {
		rt.renderHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	if err := rt.db.DeleteCustomDomain(r.Context(), domain.ID, "admin", actorID, time.Now().UTC()); err != nil {
		http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?error=delete", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.adminBasePath()+"/domains?deleted=1", http.StatusSeeOther)
}

func (rt *Router) renewAdminCustomDomainSSL(w http.ResponseWriter, r *http.Request) {
	domain, ok := rt.adminCustomDomain(w, r)
	if !ok {
		return
	}
	if !parseAdminCustomDomainForm(w, r, nil) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if rt.customDomainSSLService == nil {
		http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?error=ssl_unavailable", http.StatusSeeOther)
		return
	}
	if _, err := rt.customDomainSSLService.Renew(r.Context(), domain.ID); err != nil {
		http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?error=ssl_renewal", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.adminCustomDomainURL(domain)+"?saved=ssl_renewed", http.StatusSeeOther)
}

func (rt *Router) adminCustomDomain(w http.ResponseWriter, r *http.Request) (*store.CustomDomain, bool) {
	name := strings.TrimSpace(r.PathValue("domain"))
	if name == "" || strings.ContainsAny(name, "/?#") {
		http.NotFound(w, r)
		return nil, false
	}
	domain, err := rt.db.GetCustomDomainByName(strings.TrimPrefix(name, "*."))
	if err != nil || adminCustomDomainName(domain) != name {
		http.NotFound(w, r)
		return nil, false
	}
	return domain, true
}

func parseAdminCustomDomainForm(w http.ResponseWriter, r *http.Request, allowed map[string]bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		return false
	}
	if len(r.PostForm["csrf_token"]) != 1 {
		return false
	}
	for key, values := range r.PostForm {
		if key != "csrf_token" && !allowed[key] || len(values) != 1 {
			return false
		}
	}
	return true
}

func adminCustomDomainName(domain *store.CustomDomain) string {
	if domain == nil {
		return ""
	}
	if domain.IsWildcard {
		return "*." + domain.Domain
	}
	return domain.Domain
}

func (rt *Router) adminCustomDomainURL(domain *store.CustomDomain) string {
	return rt.adminBasePath() + "/domains/" + url.PathEscape(adminCustomDomainName(domain))
}
