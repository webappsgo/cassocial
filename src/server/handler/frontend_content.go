package handler

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	commonhttputil "github.com/webappsgo/cassocial/src/common/httputil"
	"golang.org/x/net/html"
)

func frontendContentNegotiationMiddleware(routes []Route, apiVersion string, next http.Handler) http.Handler {
	return frontendContentNegotiationMiddlewareFrom(func() []Route { return routes }, apiVersion, next)
}

func frontendContentNegotiationMiddlewareFrom(routeSource func() []Route, apiVersion string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		routes := routeSource()
		page := matchFrontendPageRoute(routes, r.Method, r.URL.Path)
		if page == nil || page.Binary != "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept")
		w.Header().Add("Vary", "User-Agent")

		format := commonhttputil.FrontendResponseFormat(r)
		if format == "json" {
			apiPath := pairedFrontendAPIPath(routes, r.URL.Path, apiVersion)
			if apiPath == "" {
				respondError(w, http.StatusNotAcceptable, "this page has no JSON representation")
				return
			}
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = apiPath
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			next.ServeHTTP(w, clone)
			return
		}
		if format != "text" {
			next.ServeHTTP(w, r)
			return
		}

		capture := newAPIResponseCapture()
		request := r
		if strings.HasSuffix(r.URL.Path, ".txt") && !routePatternMatches(page.Path, r.URL.Path) {
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = strings.TrimSuffix(r.URL.Path, ".txt")
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			request = clone
		}
		next.ServeHTTP(capture, request)
		if capture.status == 0 {
			capture.status = http.StatusOK
		}
		contentType := strings.ToLower(strings.TrimSpace(strings.Split(capture.header.Get("Content-Type"), ";")[0]))
		if contentType != "text/html" || capture.status < 200 || capture.status >= 300 {
			copyCapturedResponse(w, capture, capture.body.Bytes(), "")
			return
		}
		copyCapturedResponse(w, capture, htmlToPlainText(capture.body.Bytes()), "text/plain; charset=utf-8")
	})
}

func matchFrontendPageRoute(routes []Route, method, path string) *Route {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for index := range routes {
		route := &routes[index]
		if route.Method == method && route.Kind == routeKindPage && routePatternMatches(route.Path, path) {
			return route
		}
	}
	if strings.HasSuffix(path, ".txt") {
		path = strings.TrimSuffix(path, ".txt")
		for index := range routes {
			route := &routes[index]
			if route.Method == method && route.Kind == routeKindPage && routePatternMatches(route.Path, path) {
				return route
			}
		}
	}
	return nil
}

func pairedFrontendAPIPath(routes []Route, pagePath, apiVersion string) string {
	pagePath = strings.TrimSuffix(pagePath, ".txt")
	apiPrefix := "/api/" + routeSegment(apiVersion, "v1")
	var candidate string
	switch {
	case pagePath == "/":
		candidate = apiPrefix
	case pagePath == "/server/docs/swagger":
		candidate = apiPrefix + "/server/swagger"
	case pagePath == "/server/docs/graphql":
		candidate = apiPrefix + "/server/graphql"
	case pagePath == "/server/preferences/tokens", strings.HasPrefix(pagePath, "/server/security/report/"):
		return ""
	case strings.HasPrefix(pagePath, "/s/"):
		candidate = apiPrefix + "/shortlinks/" + strings.TrimPrefix(pagePath, "/s/")
	case pagePath == "":
		return ""
	default:
		candidate = apiPrefix + pagePath
	}
	page := matchFrontendPageRoute(routes, http.MethodGet, pagePath)
	if page != nil && (page.Path == "/{slug}" || page.Path == "/{slug}/qr") {
		candidate = apiPrefix + "/profiles" + pagePath
	}
	for _, route := range routes {
		if route.Kind == routeKindAPI && route.Method == http.MethodGet && routePatternMatches(route.Path, candidate) {
			return candidate
		}
	}
	return ""
}

func htmlToPlainText(document []byte) []byte {
	root, err := html.Parse(bytes.NewReader(document))
	if err != nil {
		return document
	}
	var builder strings.Builder
	var render func(*html.Node)
	render = func(node *html.Node) {
		if node == nil {
			return
		}
		if node.Type == html.ElementNode {
			switch strings.ToLower(node.Data) {
			case "script", "style", "noscript", "svg", "template", "head":
				return
			case "br", "hr":
				appendTextLineBreak(&builder)
				return
			case "img":
				if alt := strings.TrimSpace(htmlAttribute(node, "alt")); alt != "" {
					appendTextWord(&builder, alt)
				}
				return
			}
			if isHTMLTextBlock(node.Data) {
				appendTextLineBreak(&builder)
			}
			if strings.EqualFold(node.Data, "li") {
				appendTextWord(&builder, "•")
			}
		}
		if node.Type == html.TextNode {
			appendTextWord(&builder, node.Data)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			render(child)
		}
		if node.Type == html.ElementNode {
			if strings.EqualFold(node.Data, "a") {
				href := safeTextHref(htmlAttribute(node, "href"))
				if href != "" && !strings.Contains(builder.String(), href) {
					appendTextWord(&builder, "("+href+")")
				}
			}
			if isHTMLTextBlock(node.Data) {
				appendTextLineBreak(&builder)
			}
		}
	}
	render(root)
	return []byte(strings.TrimSpace(builder.String()) + "\n")
}

func isHTMLTextBlock(name string) bool {
	switch strings.ToLower(name) {
	case "address", "article", "blockquote", "dd", "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "li", "main", "ol", "p", "section", "table", "tr", "ul":
		return true
	default:
		return false
	}
}

func appendTextLineBreak(builder *strings.Builder) {
	if builder.Len() > 0 && builder.String()[builder.Len()-1] != '\n' {
		builder.WriteByte('\n')
	}
}

func appendTextWord(builder *strings.Builder, value string) {
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return
	}
	if builder.Len() > 0 {
		last := builder.String()[builder.Len()-1]
		first, _ := utf8.DecodeRuneInString(value)
		if last != ' ' && last != '\n' && !strings.ContainsRune(",.;:!?)]}%", first) {
			builder.WriteByte(' ')
		}
	}
	builder.WriteString(value)
}

func htmlAttribute(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return attribute.Val
		}
	}
	return ""
}

func safeTextHref(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "javascript" || parsed.Scheme == "data" || parsed.Scheme == "vbscript" {
		return ""
	}
	return value
}
