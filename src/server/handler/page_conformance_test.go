package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	xhtml "golang.org/x/net/html"
)

func TestRegisteredPagesAndErrorPagesConform(t *testing.T) {
	rt := newTestRouter(t)
	tests := make([]struct {
		name  string
		path  string
		hub   string
		isHub bool
	}, 0, len(pageRegistry))
	for _, page := range pageRegistry {
		if page.Enabled != nil && page.Enabled(rt) {
			tests = append(tests, struct {
				name  string
				path  string
				hub   string
				isHub bool
			}{name: page.Path, path: page.Path, hub: "/server/" + page.Hub, isHub: page.IsHub})
		}
	}
	if len(tests) == 0 {
		t.Fatal("page registry has no enabled pages")
	}

	rendered := make(map[string]string, len(tests))
	for _, page := range tests {
		t.Run(page.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, page.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", page.path, response.Code, response.Body.String())
			}
			document := conformanceDocument(t, response.Body.String())
			rendered[page.path] = response.Body.String()
			assertPageConformance(t, rt, document, page.path, page.hub, page.isHub)
		})
	}
	assertRegisteredInternalLinksResolve(t, rt, rendered)

	for _, hub := range []string{"/server/preferences", "/server/help"} {
		hubHTML, ok := rendered[hub]
		if !ok {
			t.Fatalf("registered hub %s was not rendered", hub)
		}
		for _, page := range pageRegistry {
			if page.Hub != strings.TrimPrefix(hub, "/server/") || page.IsHub || (page.Enabled != nil && !page.Enabled(rt)) {
				continue
			}
			if count := strings.Count(hubHTML, `href="`+page.Path+`"`); count != 1 {
				t.Errorf("hub %s links to registered page %s %d times, want once", hub, page.Path, count)
			}
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/api/"+routeSegment(rt.cfg.Server.APIVersion, "v1")+"/server/help", nil)
	helpResponse := httptest.NewRecorder()
	rt.Handler().ServeHTTP(helpResponse, request)
	if helpResponse.Code != http.StatusOK {
		t.Fatalf("help JSON endpoint returned %d: %s", helpResponse.Code, helpResponse.Body.String())
	}
	for _, page := range rt.registeredHubPages("help") {
		if count := strings.Count(helpResponse.Body.String(), `"path":"`+page.Path+`"`); count != 1 {
			t.Errorf("help JSON lists registered page %s %d times, want once", page.Path, count)
		}
	}

	for _, status := range []int{400, 401, 403, 404, 500, 502, 503} {
		t.Run(fmt.Sprintf("error-%d", status), func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			response := httptest.NewRecorder()
			rt.renderHTTPError(response, request, status)
			document := conformanceDocument(t, response.Body.String())
			assertPageConformance(t, rt, document, "/", "", true)
			assertPublicHeaderConformance(t, fmt.Sprintf("error-%d", status), conformanceNodes(document))
		})
	}
}

func TestAdminShellNavigationUsesTranslationKeys(t *testing.T) {
	newTestRouter(t)
	data := BaseTemplateData{
		SiteName:      "Cassocial",
		Lang:          "fr",
		Direction:     "ltr",
		AdminBase:     "/server/admin",
		AdminPath:     "admin",
		AdminTheme:    "dark",
		AdminFontSize: "medium",
		T:             func(key string) string { return "translated:" + key },
	}
	response := httptest.NewRecorder()
	renderTemplate(response, "admin", data)
	if response.Code != http.StatusOK {
		t.Fatalf("admin shell response = %d: %s", response.Code, response.Body.String())
	}
	for _, key := range []string{
		"admin.title",
		"admin.management",
		"admin.users",
		"admin.configuration",
		"admin.url.title",
		"admin.security",
		"admin.system",
		"admin.settings",
		"admin.email.nav",
		"admin.announcements.nav",
		"admin.footer.nav",
		"admin.i2p.nav",
		"admin.tor.nav",
		"admin.geoip.title",
		"admin.blocklists.title",
		"admin.encryption.nav",
		"admin.scheduler.title",
		"admin.logs.nav",
	} {
		if !strings.Contains(response.Body.String(), "translated:"+key) {
			t.Errorf("admin shell did not translate %q", key)
		}
	}
}

func conformanceDocument(t *testing.T, source string) *xhtml.Node {
	t.Helper()
	document, err := xhtml.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse rendered HTML: %v", err)
	}
	return document
}

func assertPageConformance(t *testing.T, rt *Router, document *xhtml.Node, pagePath, hubPath string, isHub bool) {
	t.Helper()
	nodes := conformanceNodes(document)
	count := func(tag string) int {
		n := 0
		for _, node := range nodes {
			if node.Type == xhtml.ElementNode && node.Data == tag {
				n++
			}
		}
		return n
	}
	if got := count("main"); got != 1 {
		t.Errorf("%s has %d main elements, want exactly one", pagePath, got)
	}
	if got := count("h1"); got != 1 {
		t.Errorf("%s has %d h1 elements, want exactly one", pagePath, got)
	} else if title := conformanceFirst(nodes, func(n *xhtml.Node) bool { return n.Type == xhtml.ElementNode && n.Data == "h1" }); !conformanceHasClass(title, "page-title") {
		t.Errorf("%s h1 does not use the page-title component", pagePath)
	}
	containers := 0
	containerWidth := false
	for _, node := range nodes {
		if !conformanceHasClass(node, "container") {
			continue
		}
		containers++
		containerWidth = containerWidth || conformanceHasClass(node, "container-sm") || conformanceHasClass(node, "container-md") || conformanceHasClass(node, "container-lg")
	}
	if containers == 0 || !containerWidth {
		t.Errorf("%s does not use a page container and a documented width modifier", pagePath)
	}

	body := conformanceFirst(nodes, func(n *xhtml.Node) bool { return n.Type == xhtml.ElementNode && n.Data == "body" })
	assertToastRegionConformance(t, rt, body, pagePath)
	focusable := conformanceFocusable(body)
	if len(focusable) < 2 || conformanceAttr(focusable[0], "href") != "#main-content" || conformanceAttr(focusable[1], "href") != "#navigation" {
		t.Errorf("%s does not start with skip-to-content and skip-to-navigation links", pagePath)
	}

	ids := make(map[string]bool)
	for _, node := range nodes {
		if node.Type != xhtml.ElementNode {
			continue
		}
		if id := conformanceAttr(node, "id"); id != "" {
			ids[id] = true
		}
		if node.Data == "style" {
			t.Errorf("%s contains a style element", pagePath)
		}
		if node.Data == "main" && conformanceAttr(node, "id") == "main-content" && !conformanceHasClass(node, "site-main") {
			t.Errorf("%s main landmark is missing the site-main layout class", pagePath)
		}
		if node.Data == "script" && conformanceAttr(node, "src") == "" && conformanceAttr(node, "type") != "application/ld+json" && strings.TrimSpace(conformanceText(node)) != "" {
			t.Errorf("%s contains an executable inline script", pagePath)
		}
		for _, attr := range node.Attr {
			name := strings.ToLower(attr.Key)
			if name == "style" {
				t.Errorf("%s contains inline style on <%s>", pagePath, node.Data)
			}
			if strings.HasPrefix(name, "on") {
				t.Errorf("%s contains inline event handler %q", pagePath, name)
			}
		}
		if node.Data == "img" {
			if _, ok := conformanceHasAttr(node, "alt"); !ok {
				t.Errorf("%s has an image without alt text", pagePath)
			}
		}
		if node.Data == "form" && strings.EqualFold(conformanceAttr(node, "method"), http.MethodPost) && !conformanceHasDescendant(node, func(n *xhtml.Node) bool { return n.Data == "input" && conformanceAttr(n, "name") == "csrf_token" }) {
			initialSetupTokenForm := strings.HasPrefix(pagePath, "/server/") && strings.HasSuffix(pagePath, "/setup") && conformanceAttr(node, "action") == pagePath && conformanceHasDescendant(node, func(n *xhtml.Node) bool { return n.Data == "input" && conformanceAttr(n, "name") == "setup_token" })
			if !initialSetupTokenForm {
				t.Errorf("%s has a POST form without csrf_token", pagePath)
			}
		}
		if node.Data == "input" || node.Data == "select" || node.Data == "textarea" {
			if node.Data == "input" && strings.EqualFold(conformanceAttr(node, "type"), "hidden") {
				continue
			}
			if !conformanceHasVisibleControlLabel(node, nodes) {
				t.Errorf("%s has an unlabeled <%s> control", pagePath, node.Data)
			}
		}
		if node.Data == "button" && strings.TrimSpace(conformanceText(node)) == "" && (strings.TrimSpace(conformanceAttr(node, "aria-label")) == "" || strings.TrimSpace(conformanceAttr(node, "title")) == "") {
			t.Errorf("%s has a button without visible text or an aria-label and tooltip", pagePath)
		}
		if node.Data == "table" {
			if !conformanceHasDescendant(node, func(n *xhtml.Node) bool { return n.Data == "caption" && strings.TrimSpace(conformanceText(n)) != "" }) {
				t.Errorf("%s has a table without a caption", pagePath)
			}
			if !conformanceHasDescendant(node, func(n *xhtml.Node) bool { return n.Data == "thead" }) {
				t.Errorf("%s has a table without thead", pagePath)
			}
			if !conformanceHasAncestorClass(node, "table-wrapper") {
				t.Errorf("%s has a table outside table-wrapper", pagePath)
			}
		}
		if conformanceHasClass(node, "section-card") {
			pageTitleCard := conformanceHasClass(node, "container-sm") && conformanceHasDescendant(node, func(n *xhtml.Node) bool { return n.Data == "h1" && conformanceHasClass(n, "page-title") })
			if !pageTitleCard && !conformanceHasDescendant(node, func(n *xhtml.Node) bool { return n.Data == "h2" }) {
				t.Errorf("%s has a section-card without an h2 heading", pagePath)
			}
		}
	}

	for _, node := range nodes {
		if node.Type != xhtml.ElementNode || node.Data != "a" {
			continue
		}
		href := strings.TrimSpace(conformanceAttr(node, "href"))
		if href == "" || strings.HasPrefix(href, "//") {
			continue
		}
		parsed, err := url.Parse(href)
		if err != nil || parsed.IsAbs() || parsed.Scheme != "" {
			continue
		}
		resolved := (&url.URL{Path: pagePath}).ResolveReference(parsed)
		if resolved.Path == "" {
			resolved.Path = pagePath
		}
		if resolved.Fragment != "" && resolved.Path == pagePath && !ids[resolved.Fragment] {
			t.Errorf("%s links to missing fragment #%s", pagePath, resolved.Fragment)
		}
		routePath := resolved.EscapedPath()
		if routePath == "" {
			routePath = "/"
		}
		if routePath == "/" || strings.HasPrefix(routePath, "/") {
			ctx := chi.NewRouteContext()
			if !rt.mux.Match(ctx, http.MethodGet, routePath) {
				t.Errorf("%s links to unresolved internal path %s", pagePath, routePath)
			}
		}
	}

	breadcrumbs := make([]*xhtml.Node, 0)
	for _, node := range nodes {
		if node.Type == xhtml.ElementNode && conformanceHasClass(node, "breadcrumb") {
			breadcrumbs = append(breadcrumbs, node)
		}
	}
	if isHub {
		if len(breadcrumbs) != 0 {
			t.Errorf("hub %s has %d breadcrumbs, want none", pagePath, len(breadcrumbs))
		}
	} else if hubPath != "" {
		if len(breadcrumbs) != 1 {
			t.Errorf("sub-page %s has %d breadcrumbs, want one", pagePath, len(breadcrumbs))
		} else if !conformanceHasDescendant(breadcrumbs[0], func(n *xhtml.Node) bool { return n.Data == "a" && conformanceAttr(n, "href") == hubPath }) {
			t.Errorf("sub-page %s breadcrumb does not link to %s", pagePath, hubPath)
		}
	}

	if pagePath == "/server/preferences" || pagePath == "/server/preferences/sync" || pagePath == "/server/help" || pagePath == "/server/help/mcp" {
		assertPublicHeaderConformance(t, pagePath, nodes)
	}
}

func assertToastRegionConformance(t *testing.T, rt *Router, body *xhtml.Node, pagePath string) {
	t.Helper()
	adminRoot := "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
	footerClass := "site-footer"
	if strings.HasPrefix(pagePath, adminRoot) && !strings.HasSuffix(pagePath, "/setup") {
		footerClass = "admin-footer"
	}
	var toast, footer, dialog, script *xhtml.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode {
			continue
		}
		switch {
		case child.Data == "footer" && conformanceHasClass(child, footerClass):
			footer = child
		case conformanceAttr(child, "id") == "toast-container":
			toast = child
		case child.Data == "dialog" && dialog == nil:
			dialog = child
		case child.Data == "script" && script == nil:
			script = child
		}
	}
	if toast == nil || footer == nil || script == nil {
		t.Errorf("%s is missing the body-level toast region, footer, or application script", pagePath)
		return
	}
	if !conformanceHasClass(toast, "toast-container") || conformanceAttr(toast, "role") != "status" {
		t.Errorf("%s toast region is missing its component class or status role", pagePath)
	}
	if toast.Parent != body || !nodePrecedes(footer, toast) || (dialog != nil && !nodePrecedes(toast, dialog)) || !nodePrecedes(toast, script) {
		t.Errorf("%s toast region must be a body child after the footer and before dialogs and the application script", pagePath)
	}
	if got, want := conformanceAttr(toast, "data-toast-duration"), strconv.Itoa(rt.cfg.Server.Notifications.WebUI.Duration); got != want {
		t.Errorf("%s toast success/info duration = %q, want configured %q", pagePath, got, want)
	}
	if got, want := conformanceAttr(toast, "data-toast-warning-duration"), strconv.Itoa(rt.cfg.Server.Notifications.WebUI.WarningDuration); got != want {
		t.Errorf("%s toast warning duration = %q, want configured %q", pagePath, got, want)
	}
}

func nodePrecedes(first, second *xhtml.Node) bool {
	if first == nil || second == nil || first.Parent == nil || first.Parent != second.Parent {
		return false
	}
	for node := first.NextSibling; node != nil; node = node.NextSibling {
		if node == second {
			return true
		}
	}
	return false
}

func assertRegisteredInternalLinksResolve(t *testing.T, rt *Router, rendered map[string]string) {
	t.Helper()
	for pagePath, source := range rendered {
		document := conformanceDocument(t, source)
		nodes := conformanceNodes(document)
		for _, node := range nodes {
			if node.Type != xhtml.ElementNode || node.Data != "a" {
				continue
			}
			href := strings.TrimSpace(conformanceAttr(node, "href"))
			if href == "" || strings.HasPrefix(href, "//") {
				continue
			}
			parsed, err := url.Parse(href)
			if err != nil || parsed.IsAbs() || parsed.Scheme != "" {
				continue
			}
			resolved := (&url.URL{Path: pagePath}).ResolveReference(parsed)
			if resolved.Path == "" {
				resolved.Path = pagePath
			}
			if resolved.Fragment != "" {
				target, exists := rendered[resolved.Path]
				if !exists {
					continue
				}
				targetDocument := conformanceDocument(t, target)
				if !conformanceHasID(conformanceNodes(targetDocument), resolved.Fragment) {
					t.Errorf("%s links to missing fragment %s#%s", pagePath, resolved.Path, resolved.Fragment)
				}
			}
			ctx := chi.NewRouteContext()
			if !rt.mux.Match(ctx, http.MethodGet, resolved.EscapedPath()) {
				t.Errorf("%s links to unresolved internal path %s", pagePath, resolved.Path)
			}
		}
	}
}

func conformanceHasID(nodes []*xhtml.Node, id string) bool {
	for _, node := range nodes {
		if node.Type == xhtml.ElementNode && conformanceAttr(node, "id") == id {
			return true
		}
	}
	return false
}

func assertPublicHeaderConformance(t *testing.T, pagePath string, nodes []*xhtml.Node) {
	t.Helper()
	headers := make([]*xhtml.Node, 0, 1)
	for _, node := range nodes {
		if node.Type == xhtml.ElementNode && node.Data == "header" && conformanceHasClass(node, "site-header") {
			headers = append(headers, node)
		}
	}
	if len(headers) != 1 {
		t.Errorf("%s has %d shared site headers, want one", pagePath, len(headers))
		return
	}
	var children []*xhtml.Node
	for child := headers[0].FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode {
			children = append(children, child)
		}
	}
	if len(children) < 2 || children[0].Data != "a" || !conformanceHasClass(children[0], "site-brand") || children[1].Data != "nav" || !conformanceHasClass(children[1], "nav-links") {
		t.Errorf("%s shared header elements are outside the required brand/nav/toggle/actions order", pagePath)
		return
	}
	links := conformanceDescendants(children[1], func(n *xhtml.Node) bool {
		return n.Type == xhtml.ElementNode && n.Data == "a" && conformanceHasClass(n, "nav-link")
	})
	wantToggle := len(links) >= 2
	wantChildren := 3
	if wantToggle {
		wantChildren = 4
	}
	if len(children) != wantChildren {
		t.Errorf("%s shared header has %d elements, want %d for %d navigation links", pagePath, len(children), wantChildren, len(links))
		return
	}
	actionsIndex := 2
	if wantToggle {
		if children[2].Data != "label" || !conformanceHasClass(children[2], "nav-toggle") {
			t.Errorf("%s drawer toggle is outside the brand/nav/toggle/actions order", pagePath)
		}
		actionsIndex = 3
	}
	if children[actionsIndex].Data != "div" || !conformanceHasClass(children[actionsIndex], "site-header-actions") {
		t.Errorf("%s header actions do not follow the navigation controls", pagePath)
	}
	if len(children) > 0 && children[0].Data == "a" && conformanceAttr(children[0], "href") != "/" {
		t.Errorf("%s brand link does not point to /", pagePath)
	}
	if len(children) > 0 {
		images := conformanceDescendants(children[0], func(n *xhtml.Node) bool { return n.Data == "img" })
		if len(images) != 1 || strings.TrimSpace(conformanceAttr(images[0], "alt")) == "" {
			t.Errorf("%s brand must contain one application-named image", pagePath)
		}
	}
	if strings.TrimSpace(conformanceAttr(children[1], "aria-label")) == "" {
		t.Errorf("%s primary navigation has no accessible name", pagePath)
	}
	current := 0
	for _, link := range conformanceDescendants(children[1], func(n *xhtml.Node) bool { return n.Type == xhtml.ElementNode && n.Data == "a" }) {
		if !conformanceHasClass(link, "nav-link") {
			t.Errorf("%s primary navigation link lacks the nav-link component class", pagePath)
		}
		if conformanceHasClass(link, "active") {
			t.Errorf("%s navigation uses a .active state instead of its ARIA state", pagePath)
		}
		if value := conformanceAttr(link, "aria-current"); value != "" {
			if value != "page" {
				t.Errorf("%s navigation link has unexpected aria-current=%q", pagePath, value)
			}
			current++
		}
	}
	if current > 1 {
		t.Errorf("%s primary navigation marks %d links as current", pagePath, current)
	}
	if wantToggle {
		if conformanceAttr(children[2], "for") != "nav-toggle" || strings.TrimSpace(conformanceAttr(children[2], "aria-label")) == "" {
			t.Errorf("%s no-JavaScript navigation toggle is not explicitly labeled and connected to its checkbox", pagePath)
		}
	}
}

func conformanceNodes(root *xhtml.Node) []*xhtml.Node {
	var nodes []*xhtml.Node
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		nodes = append(nodes, node)
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	return nodes
}

func conformanceFirst(nodes []*xhtml.Node, match func(*xhtml.Node) bool) *xhtml.Node {
	for _, node := range nodes {
		if match(node) {
			return node
		}
	}
	return nil
}

func conformanceFocusable(root *xhtml.Node) []*xhtml.Node {
	if root == nil {
		return nil
	}
	var focusable []*xhtml.Node
	for _, node := range conformanceNodes(root) {
		if node.Type != xhtml.ElementNode {
			continue
		}
		switch node.Data {
		case "a":
			if conformanceAttr(node, "href") != "" {
				focusable = append(focusable, node)
			}
		case "button", "select", "textarea", "summary":
			focusable = append(focusable, node)
		case "input":
			if !strings.EqualFold(conformanceAttr(node, "type"), "hidden") {
				focusable = append(focusable, node)
			}
		}
		if tabindex := conformanceAttr(node, "tabindex"); tabindex != "" && tabindex != "-1" {
			focusable = append(focusable, node)
		}
	}
	return focusable
}

func conformanceAttr(node *xhtml.Node, name string) string {
	value, _ := conformanceHasAttr(node, name)
	return value
}

func conformanceHasAttr(node *xhtml.Node, name string) (string, bool) {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val, true
		}
	}
	return "", false
}

func conformanceHasClass(node *xhtml.Node, class string) bool {
	for _, value := range strings.Fields(conformanceAttr(node, "class")) {
		if value == class {
			return true
		}
	}
	return false
}

func conformanceHasDescendant(root *xhtml.Node, match func(*xhtml.Node) bool) bool {
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode && match(child) || conformanceHasDescendant(child, match) {
			return true
		}
	}
	return false
}

func conformanceDescendants(root *xhtml.Node, match func(*xhtml.Node) bool) []*xhtml.Node {
	var found []*xhtml.Node
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && match(child) {
				found = append(found, child)
			}
			walk(child)
		}
	}
	walk(root)
	return found
}

func conformanceHasAncestorClass(node *xhtml.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if conformanceHasClass(parent, class) {
			return true
		}
	}
	return false
}

func conformanceText(node *xhtml.Node) string {
	var text strings.Builder
	var walk func(*xhtml.Node)
	walk = func(current *xhtml.Node) {
		if current.Type == xhtml.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return text.String()
}

func conformanceHasVisibleControlLabel(control *xhtml.Node, nodes []*xhtml.Node) bool {
	id := conformanceAttr(control, "id")
	if id != "" {
		for _, node := range nodes {
			if node.Type == xhtml.ElementNode && node.Data == "label" && conformanceAttr(node, "for") == id && strings.TrimSpace(conformanceText(node)) != "" {
				return true
			}
		}
	}
	for _, labelledBy := range strings.Fields(conformanceAttr(control, "aria-labelledby")) {
		for _, node := range nodes {
			if node.Type == xhtml.ElementNode && conformanceAttr(node, "id") == labelledBy && strings.TrimSpace(conformanceText(node)) != "" {
				return true
			}
		}
	}
	for parent := control.Parent; parent != nil; parent = parent.Parent {
		if parent.Data == "label" && strings.TrimSpace(conformanceText(parent)) != "" {
			return true
		}
	}
	return false
}
