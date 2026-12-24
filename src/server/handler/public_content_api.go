package handler

import (
	"net/http"
	"strings"
)

func helpSections(rt *Router, r *http.Request) []PublicPageSection {
	api := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	publicAPIExamples := "Use this instance's URL with " + api + "/profiles/{slug} and " + api + "/profiles/{slug}/links, requesting application/json."
	profileURL := rt.buildURL(r, api+"/profiles/{slug}")
	linksURL := rt.buildURL(r, api+"/profiles/{slug}/links")
	if profileURL != "" && linksURL != "" {
		publicAPIExamples = "Fetch a public profile: curl -H 'Accept: application/json' " + profileURL + ". Fetch its links: curl -H 'Accept: application/json' " + linksURL + "."
	}
	return []PublicPageSection{
		{Title: "Getting started", Body: "Create an account at /server/auth/register, sign in at /server/auth/login, and open /users/ to create and manage profiles and links."},
		{Title: "Profile pages", Body: "A public profile is served at /{slug}. Owners can edit profile details, arrange links, customize themes, and review profile analytics in /users/. Private profiles return 404 to visitors who are not their owner."},
		{Title: "Public API examples", Body: publicAPIExamples},
		{Title: "Authenticated API", Body: "Create and manage profiles at " + api + "/users/profiles. These routes require a Regular User bearer token. API documentation is available at /server/docs/swagger."},
		{Title: "Recovery and account security", Body: "Use /server/auth/password/forgot to request a password reset when outbound email is configured. Configure two-factor authentication from account settings. Do not share account tokens."},
		{Title: "Frequently asked questions", Body: "Where is a profile? Open /{slug}. How do I add a social link? Sign in and use the profile editor under /users/. Who operates this server? Each instance is independently self-hosted; see /server/security for its published reporting channels."},
	}
}

func (rt *Router) aboutAPI(w http.ResponseWriter, r *http.Request) {
	content, format, ok := rt.pageContentSource(r, "about")
	if !ok {
		var lines []string
		for _, section := range aboutSections(rt.brandingTextForRequest(rt.cfg.Server.Branding.Description, r)) {
			lines = append(lines, "## "+section.Title+"\n\n"+section.Body)
		}
		content = "# " + rt.cfg.Server.Branding.Title + "\n\n" + strings.Join(lines, "\n\n") + "\n\n[Project source](https://github.com/webappsgo/cassocial)."
		format = "markdown"
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"title": rt.cfg.Server.Branding.Title, "content": content, "format": format}})
}

func (rt *Router) helpAPI(w http.ResponseWriter, r *http.Request) {
	content, _, ok := rt.pageContentSource(r, "help")
	if !ok {
		var lines []string
		for _, section := range helpSections(rt, r) {
			lines = append(lines, "## "+section.Title+"\n\n"+section.Body)
		}
		content = strings.Join(lines, "\n\n")
	}
	pages := make([]map[string]string, 0)
	for _, page := range rt.registeredHubPages("help") {
		pages = append(pages, map[string]string{"title": rt.i18n.Translate(page.TitleKey, "en"), "path": page.Path})
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"title": "Help", "content": content, "format": "markdown", "pages": pages}})
}

func (rt *Router) privacyAPI(w http.ResponseWriter, r *http.Request) {
	privacy := rt.effectivePrivacyConfig()
	language := rt.i18n.DetectLanguage(r)
	analyticsDescription := rt.i18n.Translate("privacy.cookies.analytics", language)
	if privacy.Data.Sold {
		analyticsDescription += " " + rt.i18n.Translate("privacy.cookies.analytics_suffix_sold", language)
	} else {
		analyticsDescription += " " + rt.i18n.Translate("privacy.cookies.analytics_suffix_not_sold", language)
	}
	cookies := map[string]any{
		"essential":   map[string]any{"enabled": true, "description": rt.i18n.Translate("privacy.cookies.essential", language)},
		"preferences": map[string]any{"enabled": privacy.Cookies.PreferencesEnabled, "description": rt.i18n.Translate("privacy.cookies.preferences", language)},
		"analytics":   map[string]any{"enabled": privacy.Cookies.AnalyticsEnabled, "description": analyticsDescription},
	}
	data := map[string]any{"sold": privacy.Data.Sold, "stored_on_server": privacy.Data.StoredOnServer, "sharing": privacy.Data.Sharing}
	result := map[string]any{
		"summary": map[string]any{"data_stored_on_server": privacy.Data.StoredOnServer, "data_sold": privacy.Data.Sold, "user_control": true},
		"cookies": cookies, "data": data,
		"tracking":    map[string]any{"enabled": false, "type": "", "type_name": ""},
		"retention":   map[string]any{"period": privacy.Retention.Period, "export_available": privacy.Retention.ExportEnabled, "deletion_available": privacy.Retention.DeletionEnabled},
		"third_party": privacy.ThirdParty,
		"content":     map[string]string{"consent_message": consentBannerMessage(privacy, func(key string) string { return rt.i18n.Translate(key, rt.i18n.DetectLanguage(r)) }), "data_usage": privacyDataUsage(privacy.Data.Sold)},
	}
	if privacy.Data.Sold {
		result["ccpa"] = map[string]any{"applicable": true, "opt_out_url": "/server/privacy#ccpa-opt-out", "user_opted_out": false}
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func defaultTermsMarkdown(appName string) string {
	return "# Terms of Service\n\n## Using this service\nUsing " + appName + " means accepting these terms; stop using it if you do not agree.\n\n## Acceptable use\nDo not use the service unlawfully, abuse other people, bypass rate limits or access controls, or test beyond the security policy at /server/security/policy.\n\n## Links and content\nYou are responsible for your account and the content and links you publish. Do not publish content you lack the right to share, impersonate others, or access another person's account or private profile without authorization. The operator may suspend accounts or remove content to protect users and operate the service.\n\n## Liability\nThe service is provided as is, without warranty of any kind. To the extent the law allows, the operator is not liable for loss arising from its use.\n\n## Changes\nThese terms may change; the current text on this page applies from the moment it is published.\n\n## Governing law\nThe laws of the United States, without regard to conflict-of-law rules, apply unless the operator's own terms text names another jurisdiction."
}

func (rt *Router) termsAPI(w http.ResponseWriter, r *http.Request) {
	content, format, ok := rt.pageContentSource(r, "terms")
	if !ok {
		content = defaultTermsMarkdown(rt.cfg.Server.Branding.Title)
		format = "markdown"
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"title": "Terms of Service", "content": content, "format": format}})
}
