package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	pathpkg "path"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const maxFooterBodyBytes = 256 * 1024

var footerWarnings sync.Map

type adminFooterPageData struct {
	BaseTemplateData
	RawHTML       string
	SanitizedHTML string
	PreviewHTML   template.HTML
	WasSanitized  bool
}

type footerTemplateData struct {
	CustomHTML     template.HTML
	DocsURL        string
	TorEnabled     bool
	TorRunning     bool
	TorExpose      bool
	OnionAddress   string
	I2PEnabled     bool
	I2PRunning     bool
	I2PAddress     string
	ProjectVersion string
	BuildDateTime  string
}

func (rt *Router) operatorHTML(r *http.Request, name string) template.HTML {
	var entry config.PageContentConfig
	switch name {
	case "header":
		entry = rt.cfg.Server.Branding.Content.Header
	case "about":
		entry = rt.cfg.Server.Branding.Content.About
	case "privacy":
		entry = rt.cfg.Server.Branding.Content.Privacy
	case "terms":
		entry = rt.cfg.Server.Branding.Content.Terms
	case "footer":
		entry = rt.cfg.Server.Branding.Content.Footer
	default:
		return ""
	}
	return rt.renderOperatorHTML(r, name, entry)
}

func (rt *Router) renderOperatorHTML(r *http.Request, name string, entry config.PageContentConfig) template.HTML {
	key := "server.branding.content." + name
	body, ok := localizedFooterBody(entry.Body, rt.i18n.DetectLanguage(r))
	if !ok {
		if entry.Body != nil {
			rt.warnFooterOnce(key, "body must be a string or localized string map")
		}
		return ""
	}
	if strings.TrimSpace(body) == "" {
		return ""
	}
	format := entry.Format
	if format == "" {
		format = "md"
	}
	if (name == "header" || name == "footer") && format != "html" || format != "md" && format != "html" && format != "txt" {
		rt.warnFooterOnce(key, "unsupported format")
		return ""
	}
	if len(body) > maxFooterBodyBytes {
		rt.warnFooterOnce(key, "body exceeds 256 KiB")
		return ""
	}
	body = replaceFooterVariables(body, rt.footerVariables(r))
	switch format {
	case "md":
		body = string(markdownTemplate(body))
	case "txt":
		paragraphs := strings.Split(strings.TrimSpace(body), "\n\n")
		for index, paragraph := range paragraphs {
			paragraphs[index] = "<p>" + template.HTMLEscapeString(strings.TrimSpace(paragraph)) + "</p>"
		}
		body = strings.Join(paragraphs, "")
	}
	clean, changed := sanitizeOperatorHTML(body, name == "about" || name == "privacy" || name == "terms" || name == "help")
	if changed {
		rt.warnFooterOnce(key, "unsafe HTML was removed")
	}
	return template.HTML(clean)
}

func localizedFooterBody(value any, language string) (string, bool) {
	switch body := value.(type) {
	case string:
		return body, true
	case map[string]string:
		if text, exists := body[language]; exists {
			return text, true
		}
		text, exists := body["default"]
		return text, exists
	case map[string]any:
		if text, exists := body[language].(string); exists {
			return text, true
		}
		text, exists := body["default"].(string)
		return text, exists
	default:
		return "", false
	}
}

func replaceFooterVariables(source string, values map[string]string) string {
	for name, value := range values {
		source = strings.ReplaceAll(source, "{"+name+"}", template.HTMLEscapeString(value))
	}
	return source
}

func (rt *Router) footerVariables(r *http.Request) map[string]string {
	var buildDateTime string
	lang := rt.i18n.DetectLanguage(r)
	zoneName := resolveDateTimeZone(rt, r)
	zone, err := time.LoadLocation(zoneName)
	if err != nil {
		zone = time.UTC
	}
	translate := func(key string) string { return rt.i18n.Translate(key, lang) }
	if buildDate, err := time.Parse(time.RFC3339, server.BuildDate); err == nil {
		buildDateTime = formatLocalizedDateTime(buildDate, "auto", "auto", lang, zone, translate)
	}
	now := time.Now().In(zone)
	values := map[string]string{
		"current_year":    formatLocalizedLayout(now, "2006", lang, zone, translate),
		"project_name":    "cassocial",
		"project_org":     "webappsgo",
		"project_version": appVersionString,
		"build_datetime":  buildDateTime,
		"onion_address":   "",
		"i2p_address":     "",
	}
	if rt.torConfig().Expose && rt.torService != nil {
		status := rt.torService.GetStatus()
		enabled, _ := status["enabled"].(bool)
		running, _ := status["running"].(bool)
		if enabled && running {
			values["onion_address"] = rt.torService.GetOnionAddress()
		}
	}
	if rt.i2pManager != nil {
		status := rt.i2pManager.Status()
		enabled, _ := status["enabled"].(bool)
		if enabled && status["state"] == "running" {
			address, _ := status["eepsite_address"].(string)
			values["i2p_address"] = address
		}
	}
	return values
}

func (rt *Router) footerTemplateData(r *http.Request) footerTemplateData {
	data := footerTemplateData{
		CustomHTML:     rt.operatorHTML(r, "footer"),
		DocsURL:        config.ProjectDocsURL,
		TorExpose:      rt.torConfig().Expose,
		I2PEnabled:     rt.cfg.Server.I2P.Enabled,
		ProjectVersion: appVersionString,
		BuildDateTime:  rt.footerVariables(r)["build_datetime"],
	}
	if rt.torService != nil {
		status := rt.torService.GetStatus()
		data.TorEnabled, _ = status["enabled"].(bool)
		data.TorRunning, _ = status["running"].(bool)
		if data.TorExpose && data.TorRunning {
			data.OnionAddress = rt.torService.GetOnionAddress()
		}
	}
	if rt.i2pManager != nil {
		status := rt.i2pManager.Status()
		data.I2PRunning = status["state"] == "running"
		if data.I2PEnabled && data.I2PRunning {
			data.I2PAddress, _ = status["eepsite_address"].(string)
		}
	}
	return data
}

func (rt *Router) warnFooterOnce(key, reason string) {
	if _, loaded := footerWarnings.LoadOrStore(key, struct{}{}); !loaded {
		log.Printf("%s was ignored: %s", key, reason)
	}
}

func sanitizeFooterHTML(source string) (string, bool) {
	return sanitizeOperatorHTML(source, false)
}

func sanitizeOperatorHTML(source string, document bool) (string, bool) {
	context := &html.Node{Type: html.ElementNode, DataAtom: atom.Div, Data: "div"}
	fragments, err := html.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return "", true
	}
	changed := false
	root := &html.Node{Type: html.ElementNode, DataAtom: atom.Div, Data: "div"}
	for _, fragment := range fragments {
		root.AppendChild(fragment)
	}
	allowed := footerAllowedElement
	if document {
		allowed = documentAllowedElement
	}
	sanitizeFooterNode(root, &changed, allowed)
	var output bytes.Buffer
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if err := html.Render(&output, child); err != nil {
			return "", true
		}
	}
	return output.String(), changed
}

// SanitizeFooterHTML removes active or unsupported markup from operator-provided footer HTML.
func SanitizeFooterHTML(source string) string {
	sanitized, _ := sanitizeFooterHTML(source)
	return sanitized
}

// ValidateFooterHTML returns sanitized markup and rejects input containing only disallowed content.
func ValidateFooterHTML(source string) (string, error) {
	if len(source) > maxFooterBodyBytes {
		return "", errors.New("custom footer HTML exceeds 256 KiB")
	}
	sanitized, changed := sanitizeFooterHTML(source)
	if strings.TrimSpace(source) != "" && strings.TrimSpace(sanitized) == "" {
		return "", errors.New("custom HTML contained only disallowed elements")
	}
	if changed && strings.TrimSpace(source) != "" {
		log.Printf("server.branding.content.footer was sanitized: removed potentially dangerous content")
	}
	return sanitized, nil
}

var documentAllowedElement = func() map[string]bool {
	allowed := make(map[string]bool, len(footerAllowedElement)+17)
	for element := range footerAllowedElement {
		allowed[element] = true
	}
	for _, element := range []string{"table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub"} {
		allowed[element] = true
	}
	return allowed
}()

func sanitizeFooterNode(node *html.Node, changed *bool, allowed map[string]bool) {
	for child := node.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == html.ElementNode {
			if footerDropSubtree[child.Data] {
				node.RemoveChild(child)
				*changed = true
				child = next
				continue
			}
			if !allowed[child.Data] {
				sanitizeFooterNode(child, changed, allowed)
				for nested := child.FirstChild; nested != nil; {
					nextNested := nested.NextSibling
					child.RemoveChild(nested)
					node.InsertBefore(nested, child)
					nested = nextNested
				}
				node.RemoveChild(child)
				*changed = true
				child = next
				continue
			}
			if strings.HasPrefix(child.Data, "h") && len(child.Data) == 2 {
				if level := child.Data[1]; level >= '1' && level <= '6' {
					replacement := int(level-'0') + 2
					if replacement > 6 {
						replacement = 6
					}
					if replacement != int(level-'0') {
						child.Data = "h" + string(rune('0'+replacement))
						child.DataAtom = atom.Lookup([]byte(child.Data))
						*changed = true
					}
				}
			}
			filtered := child.Attr[:0]
			for _, attribute := range child.Attr {
				if allowedFooterAttribute(attribute.Key, child.Data) && safeFooterAttribute(attribute.Key, attribute.Val) {
					filtered = append(filtered, attribute)
				} else {
					*changed = true
				}
			}
			child.Attr = filtered
			if child.Data == "a" {
				setFooterRel(child)
			}
			sanitizeFooterNode(child, changed, allowed)
		}
		child = next
	}
}

func allowedFooterAttribute(name, element string) bool {
	if name == "class" || name == "id" {
		return true
	}
	switch element {
	case "a":
		return name == "href" || name == "title" || name == "target" || name == "rel"
	case "img":
		return name == "src" || name == "alt" || name == "title" || name == "width" || name == "height"
	default:
		return false
	}
}

func safeFooterAttribute(name, value string) bool {
	if name != "href" && name != "src" {
		return name != "target" || value == "_blank" || value == "_self"
	}
	value = strings.TrimSpace(value)
	if strings.ContainsAny(value, "\\\r\n\t") || strings.HasPrefix(value, "//") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Scheme != "" && parsed.Scheme != "https" {
		return false
	}
	if parsed.Host != "" && parsed.Scheme == "" {
		return false
	}
	decodedPath, err := url.PathUnescape(parsed.EscapedPath())
	if err != nil {
		return false
	}
	cleanPath := pathpkg.Clean("/" + strings.TrimPrefix(decodedPath, "/"))
	if cleanPath == "/server/contact" || strings.HasPrefix(cleanPath, "/server/contact/") {
		return false
	}
	return true
}

func setFooterRel(node *html.Node) {
	external := hasFooterAttribute(node, "target", "_blank")
	for _, attribute := range node.Attr {
		if attribute.Key == "href" {
			parsed, err := url.Parse(attribute.Val)
			external = external || err == nil && parsed.Scheme == "https"
			break
		}
	}
	if !external {
		return
	}
	for index := range node.Attr {
		if node.Attr[index].Key == "rel" {
			node.Attr[index].Val = "noopener noreferrer"
			return
		}
	}
	node.Attr = append(node.Attr, html.Attribute{Key: "rel", Val: "noopener noreferrer"})
}

func hasFooterAttribute(node *html.Node, name, value string) bool {
	for _, attribute := range node.Attr {
		if attribute.Key == name && attribute.Val == value {
			return true
		}
	}
	return false
}

var footerAllowedElement = map[string]bool{
	"p": true, "br": true, "span": true, "div": true, "strong": true,
	"b": true, "em": true, "i": true, "u": true, "s": true, "small": true,
	"a": true, "img": true, "ul": true, "ol": true, "li": true, "h1": true, "h2": true,
	"h3": true, "h4": true, "h5": true, "h6": true,
}

var footerDropSubtree = map[string]bool{
	"script": true, "style": true, "iframe": true, "frame": true,
	"object": true, "embed": true, "form": true, "input": true,
	"button": true, "noscript": true, "link": true, "meta": true, "base": true,
}

func (rt *Router) serveAdminFooter(w http.ResponseWriter, r *http.Request) {
	raw, _ := localizedFooterBody(rt.cfg.Server.Branding.Content.Footer.Body, rt.i18n.DetectLanguage(r))
	sanitized, changed := sanitizeFooterHTML(raw)
	data := adminFooterPageData{
		BaseTemplateData: newBaseData(rt, r),
		RawHTML:          raw,
		SanitizedHTML:    sanitized,
		PreviewHTML:      template.HTML(replaceFooterVariables(sanitized, rt.footerVariables(r))),
		WasSanitized:     changed,
	}
	data.MetaTitle = "Footer"
	data.ActiveNav = "footer"
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = "Footer content saved."
	}
	renderTemplate(w, "admin_footer", data)
}

func (rt *Router) updateAdminFooter(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFooterBodyBytes+1)
	var raw string
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var payload struct {
			HTML any `json:"html"`
		}
		if err := decoder.Decode(&payload); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "html exceeds 256 KiB")
				return
			}
			respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid footer content")
			return
		}
		value, ok := payload.HTML.(string)
		if !ok {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "html must be a string")
			return
		}
		raw = value
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid footer content", http.StatusBadRequest)
			return
		}
		raw = r.FormValue("html")
	}
	if len(raw) > maxFooterBodyBytes {
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "html exceeds 256 KiB")
		} else {
			http.Error(w, "Footer content exceeds 256 KiB", http.StatusRequestEntityTooLarge)
		}
		return
	}
	previous := rt.cfg.Server.Branding.Content.Footer
	if strings.TrimSpace(raw) == "" {
		rt.cfg.Server.Branding.Content.Footer = config.FooterContentConfig{}
	} else if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		body := updateLocalizedFooterBody(rt.cfg.Server.Branding.Content.Footer.Body, rt.i18n.DetectLanguage(r), raw)
		rt.cfg.Server.Branding.Content.Footer = config.FooterContentConfig{Format: "html", Body: body}
	} else {
		rt.cfg.Server.Branding.Content.Footer = config.FooterContentConfig{Format: "html", Body: raw}
	}
	if err := rt.cfg.WriteConfigPath([]string{"server", "branding", "content", "footer"}, rt.cfg.Server.Branding.Content.Footer, rt.cfg.Server.Branding.Content.Footer.Body == nil); err != nil {
		rt.cfg.Server.Branding.Content.Footer = previous
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			respondAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not save footer content")
		} else {
			http.Error(w, "Could not save footer content", http.StatusInternalServerError)
		}
		return
	}
	sanitized, changed := sanitizeFooterHTML(raw)
	if changed {
		rt.warnFooterOnce("server.branding.content.footer", "unsafe HTML was removed")
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"html": raw, "sanitized": sanitized, "modified": changed}})
		return
	}
	http.Redirect(w, r, rt.adminBasePath()+"/footer?saved=1", http.StatusSeeOther)
}

func updateLocalizedFooterBody(current any, language, value string) any {
	switch body := current.(type) {
	case map[string]string:
		updated := make(map[string]string, len(body)+1)
		for key, text := range body {
			updated[key] = text
		}
		updated[language] = value
		return updated
	case map[string]any:
		updated := make(map[string]any, len(body)+1)
		for key, text := range body {
			updated[key] = text
		}
		updated[language] = value
		return updated
	default:
		return value
	}
}

func (rt *Router) getAdminFooterAPI(w http.ResponseWriter, r *http.Request) {
	raw, _ := localizedFooterBody(rt.cfg.Server.Branding.Content.Footer.Body, rt.i18n.DetectLanguage(r))
	sanitized, changed := sanitizeFooterHTML(raw)
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"html": raw, "sanitized": sanitized, "modified": changed}})
}

func (rt *Router) patchAdminFooterAPI(w http.ResponseWriter, r *http.Request) {
	rt.updateAdminFooter(w, r)
}
