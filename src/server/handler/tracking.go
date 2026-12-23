package handler

import (
	"encoding/json"
	"html"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type tracker struct {
	tags string
	body string
}

func jsString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func trackerFor(cfg config.TrackingConfig) (tracker, bool) {
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(strings.TrimSpace(cfg.URL), "/")
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return tracker{
				tags: `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`,
				body: "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}" +
					"gtag('js',new Date());gtag('config'," + jsString(cfg.ID) + ");",
			}, true
		}
		return tracker{
			tags: `<script async src="https://www.google-analytics.com/analytics.js"></script>`,
			body: "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;" +
				"ga('create'," + jsString(cfg.ID) + ",'auto');ga('send','pageview');",
		}, true
	case "matomo", "piwik":
		return tracker{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);" +
			"_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + jsString(base+"/matomo.php") + "]);" +
			"_paq.push(['setSiteId'," + jsString(cfg.ID) + "]);var g=document.createElement('script');" +
			"g.async=true;g.src=" + jsString(base+"/matomo.js") + ";document.head.appendChild(g);"}, true
	case "owa":
		return tracker{body: "var owa_baseUrl=" + jsString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];" +
			"owa_cmds.push(['setSiteId'," + jsString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);" +
			"var o=document.createElement('script');o.async=true;" +
			"o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}, true
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if base != "" {
			src = base + "/tracker.js"
		}
		return tracker{tags: `<script src="` + html.EscapeString(src) + `" data-site="` + id + `" defer></script>`}, true
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if base != "" {
			src = base + "/js/script.js"
		}
		return tracker{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`}, true
	case "umami":
		return tracker{tags: `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`}, true
	case "simple":
		return tracker{tags: `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`}, true
	case "cloudflare":
		beacon, _ := json.Marshal(map[string]string{"token": cfg.ID})
		return tracker{tags: `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='` + html.EscapeString(string(beacon)) + `'></script>`}, true
	case "", "none":
		return tracker{}, false
	default:
		return tracker{}, false
	}
}

func analyticsCategoryAvailable(cfg config.ServerConfig) bool {
	if !privacyCookieCategoryOffered(cfg, "analytics") {
		return false
	}
	_, configured := trackerFor(cfg.Tracking)
	return configured
}

func privacyCookieCategoryOffered(cfg config.ServerConfig, name string) bool {
	switch name {
	case "preferences":
		return cfg.Privacy.Cookies.PreferencesEnabled
	case "analytics":
		return cfg.Privacy.Cookies.AnalyticsEnabled
	default:
		return false
	}
}

func analyticsConsentAllowed(cfg config.ServerConfig, consent *cookieConsent) bool {
	return consent != nil && consent.Analytics && analyticsCategoryAvailable(cfg)
}

func trackingMarkup(cfg config.TrackingConfig, consent bool, overlay bool) (template.HTML, template.HTML) {
	if !consent || overlay {
		return "", ""
	}
	tracker, ok := trackerFor(cfg)
	if !ok {
		return "", ""
	}
	tags := tracker.tags
	if tracker.body != "" {
		tags += `<script async src="/server/tracking.js"></script>`
	}
	var noscript template.HTML
	if strings.EqualFold(cfg.Type, "simple") {
		noscript = `<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade" /></noscript>`
	}
	return template.HTML(tags), noscript
}

func trackingOverlayRequest(r *http.Request) bool {
	if server.IsI2PRequest(r.Context()) || overlayHost(r.Host) {
		return true
	}
	if !server.IsTrustedProxyRequest(r) {
		return false
	}
	for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		if host := strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0]); host != "" {
			return overlayHost(host)
		}
	}
	return false
}

func overlayHost(value string) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func (rt *Router) serveTrackingJavaScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	consent := readCookieConsent(r)
	if !analyticsConsentAllowed(rt.cfg.Server, consent) || trackingOverlayRequest(r) {
		http.NotFound(w, r)
		return
	}
	tracker, ok := trackerFor(rt.cfg.Server.Tracking)
	if !ok || tracker.body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(tracker.body))
}

func trackingCSPHosts(cfg config.TrackingConfig) (scripts, connects []string) {
	add := func(target *[]string, value string) {
		for _, existing := range *target {
			if existing == value {
				return
			}
		}
		*target = append(*target, value)
	}
	addBoth := func(origin string) {
		add(&scripts, origin)
		add(&connects, origin)
	}
	typeName := strings.ToLower(strings.TrimSpace(cfg.Type))
	usesCustomURL := typeName == "matomo" || typeName == "piwik" || typeName == "owa" || typeName == "fathom" || typeName == "plausible" || typeName == "umami"
	if usesCustomURL && cfg.URL != "" {
		if parsed, err := url.Parse(cfg.URL); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			addBoth(parsed.Scheme + "://" + parsed.Host)
		}
	}
	switch typeName {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			add(&scripts, "https://www.googletagmanager.com")
			addBoth("https://www.google-analytics.com")
		} else {
			addBoth("https://www.google-analytics.com")
		}
	case "fathom":
		if cfg.URL == "" {
			addBoth("https://cdn.usefathom.com")
		}
	case "plausible":
		if cfg.URL == "" {
			addBoth("https://plausible.io")
		}
	case "simple":
		add(&scripts, "https://scripts.simpleanalyticscdn.com")
		add(&connects, "https://queue.simpleanalyticscdn.com")
	case "cloudflare":
		addBoth("https://static.cloudflareinsights.com")
	}
	return scripts, connects
}
