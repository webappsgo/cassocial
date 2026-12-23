package handler

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userDomainsPageData struct {
	BaseTemplateData
	Domains []store.CustomDomain
	Error   string
	Saved   bool
	Deleted bool
}

type userDomainPageData struct {
	BaseTemplateData
	Domain       *store.CustomDomain
	DNS          customDomainDNSInstructions
	View         string
	SSLProvider  string
	Error        string
	Verified     bool
	Saved        bool
	SSLExpiry    string
	SSLExpiryISO string
}

type userDomainDeletePageData struct {
	BaseTemplateData
	Domain *store.CustomDomain
	Error  string
}

func (rt *Router) serveUserDomains(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domains, err := rt.db.ListCustomDomainsForOwner(store.CustomDomainOwnerUser, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Custom domains"
	renderTemplate(w, "user_domains", userDomainsPageData{BaseTemplateData: base, Domains: domains, Error: r.URL.Query().Get("error"), Saved: r.URL.Query().Get("saved") == "1", Deleted: r.URL.Query().Get("deleted") == "1"})
}

func (rt *Router) serveUserDomainAdd(w http.ResponseWriter, r *http.Request) {
	if _, ok := userDomainPageUser(w, r); !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Add a custom domain"
	renderTemplate(w, "user_domain_add", userDomainsPageData{BaseTemplateData: base, Error: r.URL.Query().Get("error")})
}

func (rt *Router) addUserDomain(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	if !parseDomainPageForm(w, r, map[string]bool{"domain": true}) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	name, apex, wildcard, err := normalizeCustomDomain(r.PostForm.Get("domain"), rt.cfg.Features.CustomDomains)
	if err != nil {
		http.Redirect(w, r, "/users/domains/add?error=invalid", http.StatusSeeOther)
		return
	}
	if err := validateCustomDomainDNS(r.Context(), name, net.DefaultResolver); err != nil {
		http.Redirect(w, r, "/users/domains/add?error=unsafe", http.StatusSeeOther)
		return
	}
	owned, err := rt.db.ListCustomDomainsForOwner(store.CustomDomainOwnerUser, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	limit := rt.cfg.Features.CustomDomains.MaxDomainsPerUser
	if limit > 0 && len(owned) >= limit {
		http.Redirect(w, r, "/users/domains/add?error=limit", http.StatusSeeOther)
		return
	}
	if _, err := rt.db.CreateCustomDomain(r.Context(), store.CustomDomainOwnerUser, userID, name, apex, wildcard, "user", userID, time.Now().UTC()); err != nil {
		http.Redirect(w, r, "/users/domains/add?error=unavailable", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users/domains?saved=1", http.StatusSeeOther)
}

func (rt *Router) serveUserDomain(w http.ResponseWriter, r *http.Request) {
	rt.renderUserDomainView(w, r, "details")
}

func (rt *Router) serveUserDomainDNS(w http.ResponseWriter, r *http.Request) {
	rt.renderUserDomainView(w, r, "dns")
}

func (rt *Router) serveUserDomainSSL(w http.ResponseWriter, r *http.Request) {
	rt.renderUserDomainView(w, r, "ssl")
}

func (rt *Router) renderUserDomainView(w http.ResponseWriter, r *http.Request, view string) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domain, ok := rt.getOwnedDomainPage(w, r, userID)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Manage " + domainNameForPage(domain)
	data := userDomainPageData{BaseTemplateData: base, Domain: domain, DNS: newCustomDomainAPI(rt.db, rt.cfg).dnsInstructions(domain), View: view, Error: r.URL.Query().Get("error")}
	if domain.SSLProvider.Valid {
		data.SSLProvider = domain.SSLProvider.String
	}
	data.Verified = r.URL.Query().Get("verified") == "1"
	data.Saved = r.URL.Query().Get("saved") == "1"
	if domain.SSLExpiresAt.Valid {
		expiresAt := time.Unix(domain.SSLExpiresAt.Int64, 0)
		data.SSLExpiry = formatTemplateTime(expiresAt, base.UserDateFormat, base.UserTimeFormat, base.Lang, templateZone(base), base.T)
		data.SSLExpiryISO = expiresAt.UTC().Format(time.RFC3339)
	}
	renderTemplate(w, "user_domain", data)
}

func (rt *Router) verifyUserDomainPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domain, ok := rt.getOwnedDomainPage(w, r, userID)
	if !ok {
		return
	}
	if !parseDomainPageForm(w, r, nil) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	ttl, ttlErr := time.ParseDuration(rt.cfg.Features.CustomDomains.VerificationTTL)
	if ttlErr != nil || ttl <= 0 || time.Now().UTC().After(time.Unix(domain.CreatedAt, 0).Add(ttl)) {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"?error=expired", http.StatusSeeOther)
		return
	}
	lookupName := "_verify." + domain.Domain
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	records, err := net.DefaultResolver.LookupTXT(ctx, lookupName)
	if err != nil {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"?error=dns", http.StatusSeeOther)
		return
	}
	matched := false
	for _, record := range records {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(record)), []byte(domain.VerificationToken)) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		_ = rt.db.RecordCustomDomainVerification(r.Context(), domain.ID, false, time.Now().UTC())
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"?error=missing", http.StatusSeeOther)
		return
	}
	if err := rt.db.RecordCustomDomainVerification(r.Context(), domain.ID, true, time.Now().UTC()); err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"?verified=1", http.StatusSeeOther)
}

func (rt *Router) configureUserDomainSSLPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domain, ok := rt.getOwnedDomainPage(w, r, userID)
	if !ok {
		return
	}
	if !parseDomainPageForm(w, r, map[string]bool{"challenge": true, "provider": true, "credentials": true}) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	var credentials map[string]string
	if raw := strings.TrimSpace(r.PostForm.Get("credentials")); raw != "" {
		if json.Unmarshal([]byte(raw), &credentials) != nil {
			http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?error=credentials", http.StatusSeeOther)
			return
		}
	}
	if rt.customDomainSSLService == nil {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?error=unavailable", http.StatusSeeOther)
		return
	}
	if _, err := rt.customDomainSSLService.ConfigureAndIssue(r.Context(), domain.ID, r.PostForm.Get("challenge"), r.PostForm.Get("provider"), credentials); err != nil {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?error=issuance", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?saved=1", http.StatusSeeOther)
}

func (rt *Router) renewUserDomainSSLPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domain, ok := rt.getOwnedDomainPage(w, r, userID)
	if !ok {
		return
	}
	if !parseDomainPageForm(w, r, nil) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if rt.customDomainSSLService == nil {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?error=unavailable", http.StatusSeeOther)
		return
	}
	if _, err := rt.customDomainSSLService.Renew(r.Context(), domain.ID); err != nil {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?error=issuance", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/ssl?saved=1", http.StatusSeeOther)
}

func (rt *Router) serveUserDomainDelete(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domain, ok := rt.getOwnedDomainPage(w, r, userID)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Delete " + domainNameForPage(domain)
	renderTemplate(w, "user_domain_delete", userDomainDeletePageData{BaseTemplateData: base, Domain: domain, Error: r.URL.Query().Get("error")})
}

func (rt *Router) deleteUserDomainPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := userDomainPageUser(w, r)
	if !ok {
		return
	}
	domain, ok := rt.getOwnedDomainPage(w, r, userID)
	if !ok {
		return
	}
	if !parseDomainPageForm(w, r, map[string]bool{"confirm": true}) {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("confirm") != domainNameForPage(domain) {
		http.Redirect(w, r, "/users/domains/"+domainRouteName(domain)+"/delete?error=confirmation", http.StatusSeeOther)
		return
	}
	if err := rt.db.DeleteCustomDomain(r.Context(), domain.ID, "user", userID, time.Now().UTC()); err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/domains?deleted=1", http.StatusSeeOther)
}

func (rt *Router) getOwnedDomainPage(w http.ResponseWriter, r *http.Request, userID string) (*store.CustomDomain, bool) {
	raw := r.PathValue("domain")
	wildcard := strings.HasPrefix(raw, "*.")
	if wildcard {
		raw = strings.TrimPrefix(raw, "*.")
	}
	name, _, _, err := normalizeCustomDomain(raw, rt.cfg.Features.CustomDomains)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	domain, err := rt.db.GetCustomDomainByName(name)
	if err != nil || domain.OwnerType != store.CustomDomainOwnerUser || domain.IsWildcard != wildcard || !sameOpaqueDomainOwnerID(domain.OwnerID, userID) {
		http.NotFound(w, r)
		return nil, false
	}
	return domain, true
}

func userDomainPageUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return "", false
	}
	w.Header().Set("Cache-Control", "no-store, private")
	return userID, true
}

func parseDomainPageForm(w http.ResponseWriter, r *http.Request, allowed map[string]bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		return false
	}
	for key, values := range r.PostForm {
		if key != "csrf_token" && !allowed[key] || len(values) != 1 {
			return false
		}
	}
	for key := range allowed {
		if len(r.PostForm[key]) != 1 {
			return false
		}
	}
	return len(r.PostForm["csrf_token"]) == 1
}

func domainNameForPage(domain *store.CustomDomain) string {
	if domain.IsWildcard {
		return "*." + domain.Domain
	}
	return domain.Domain
}

func domainRouteName(domain *store.CustomDomain) string { return domainNameForPage(domain) }
