//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const (
	e2eAdminLoginPath     = "/server/auth/login"
	e2eAdminDashboardPath = "/server/administration"
	e2eAdminUsername      = "e2e-admin"
	e2eAdminPassword      = "E2E-Test-Password-482!"
)

var (
	e2eCSRFTokenPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	e2eLogoutAction     = regexp.MustCompile(`action="([^"]+/logout)"`)
)

func TestTier1SSRAdminLoginLogout(t *testing.T) {
	client := e2eAdminHTTPClient(t)
	response, _ := e2eAdminRequest(t, client, http.MethodGet, baseURL+e2eAdminDashboardPath, nil)
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != e2eAdminLoginPath {
		t.Fatalf("unauthenticated dashboard response = %d %q, want redirect to login", response.StatusCode, response.Header.Get("Location"))
	}

	response, body := e2eAdminRequest(t, client, http.MethodGet, baseURL+e2eAdminLoginPath, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("login page status = %d, want 200", response.StatusCode)
	}
	for _, expected := range []string{"<title>Login | Cassocial</title>", `name="viewport"`, `name="csrf_token"`, `name="username"`, `name="password"`} {
		if !bytes.Contains(body, []byte(expected)) {
			t.Errorf("server-rendered login page is missing %q", expected)
		}
	}
	csrfToken := e2eCSRFTokenPattern.FindSubmatch(body)
	if len(csrfToken) != 2 {
		t.Fatal("login page did not contain a CSRF token")
	}

	invalid := url.Values{"username": {"missing-admin"}, "password": {"wrong-password"}, "csrf_token": {string(csrfToken[1])}}
	response, body = e2eAdminRequest(t, client, http.MethodPost, baseURL+e2eAdminLoginPath, strings.NewReader(invalid.Encode()))
	if response.StatusCode != http.StatusUnauthorized || !bytes.Contains(body, []byte("Invalid username or password")) {
		t.Fatalf("invalid login response = %d; body did not contain the generic authentication error", response.StatusCode)
	}
	for _, hint := range []string{"user not found", "unknown user", "account does not exist"} {
		if bytes.Contains(bytes.ToLower(body), []byte(hint)) {
			t.Errorf("invalid login leaked user-existence hint %q", hint)
		}
	}

	valid := url.Values{"username": {e2eAdminUsername}, "password": {e2eAdminPassword}, "csrf_token": {string(csrfToken[1])}}
	response, _ = e2eAdminRequest(t, client, http.MethodPost, baseURL+e2eAdminLoginPath, strings.NewReader(valid.Encode()))
	if response.StatusCode != http.StatusSeeOther || !strings.HasPrefix(response.Header.Get("Location"), e2eAdminDashboardPath) {
		t.Fatalf("valid admin login response = %d %q, want dashboard redirect", response.StatusCode, response.Header.Get("Location"))
	}
	loginLocation := response.Header.Get("Location")
	if !strings.HasPrefix(loginLocation, "/") {
		t.Fatalf("login redirect location is not a local path: %q", loginLocation)
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+loginLocation, nil)
	if response.StatusCode == http.StatusSeeOther {
		response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+response.Header.Get("Location"), nil)
	}
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("Admin Dashboard")) {
		t.Fatalf("authenticated dashboard response = %d; dashboard content missing", response.StatusCode)
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/server/administration/e2e-admin/notifications", nil)
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<title>Notifications | Admin | Cassocial</title>")) || !bytes.Contains(body, []byte("No notifications")) {
		t.Fatalf("admin notification center response = %d; expected server-rendered empty state", response.StatusCode)
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/server/administration/e2e-admin/notifications/preferences", nil)
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("Notification Preferences")) {
		t.Fatalf("admin notification preferences response = %d; preferences page missing", response.StatusCode)
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/server/administration/e2e-admin/notifications", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin notification page after preferences status = %d: %s", response.StatusCode, body)
	}
	csrfToken = e2eCSRFTokenPattern.FindSubmatch(body)
	logoutAction := e2eLogoutAction.FindSubmatch(body)
	if len(csrfToken) != 2 || len(logoutAction) != 2 {
		t.Fatal("admin dashboard did not render a CSRF-protected logout form")
	}
	logout := url.Values{"csrf_token": {string(csrfToken[1])}}
	response, _ = e2eAdminRequest(t, client, http.MethodPost, baseURL+string(logoutAction[1]), strings.NewReader(logout.Encode()))
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != e2eAdminLoginPath {
		t.Fatalf("logout response = %d %q, want login redirect", response.StatusCode, response.Header.Get("Location"))
	}
	response, _ = e2eAdminRequest(t, client, http.MethodGet, baseURL+e2eAdminDashboardPath, nil)
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != e2eAdminLoginPath {
		t.Fatalf("dashboard after logout = %d %q, want login redirect", response.StatusCode, response.Header.Get("Location"))
	}
}

func TestTier2NoJavaScriptAdminLoginLogout(t *testing.T) {
	ctx, cancel := newBrowserContext(t, true)
	defer cancel()
	e2eBrowserAdminFlow(t, ctx)
}

func TestTier3FullBrowserAdminLoginLogout(t *testing.T) {
	ctx, cancel := newBrowserContext(t, false)
	defer cancel()
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, runtime.Enable, cdp.Empty{}); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, log.Enable, cdp.Empty{}); err != nil {
		t.Fatal(err)
	}
	consoleMessages := chromedp.Console(ctx)
	requestFailures := chromedp.Events(ctx, network.LoadingFailed)
	e2eBrowserAdminFlow(t, ctx)
	e2eBrowserCopyFeedback(t, ctx)
	e2eBrowserToastBehavior(t, ctx)
	cancel()

	var consoleErrors []string
	for message, err := range consoleMessages {
		if err != nil {
			break
		}
		if message.IsException() || message.Type == chromedp.ConsoleError {
			consoleErrors = append(consoleErrors, message.String())
		}
	}
	var failedRequests []string
	for event, err := range requestFailures {
		if err != nil {
			break
		}
		failedRequests = append(failedRequests, event.ErrorText)
	}
	if len(consoleErrors) > 0 {
		t.Errorf("admin browser console errors: %s", strings.Join(consoleErrors, "; "))
	}
	if len(failedRequests) > 0 {
		t.Errorf("failed admin browser requests: %s", strings.Join(failedRequests, "; "))
	}
}

func TestTier1SSRComplianceDashboard(t *testing.T) {
	client := e2eAdminHTTPClient(t)
	response, body := e2eAdminRequest(t, client, http.MethodGet, baseURL+e2eAdminLoginPath, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin login page status = %d", response.StatusCode)
	}
	csrfToken := e2eCSRFTokenPattern.FindSubmatch(body)
	if len(csrfToken) != 2 {
		t.Fatal("admin login page did not contain a CSRF token")
	}
	valid := url.Values{"username": {e2eAdminUsername}, "password": {e2eAdminPassword}, "csrf_token": {string(csrfToken[1])}}
	response, _ = e2eAdminRequest(t, client, http.MethodPost, baseURL+e2eAdminLoginPath, strings.NewReader(valid.Encode()))
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin login response = %d", response.StatusCode)
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/server/administration/compliance", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("compliance dashboard status = %d: %s", response.StatusCode, body)
	}
	for _, expected := range []string{"<title>Compliance dashboard | Admin | Cassocial</title>", `name="viewport"`, "Enabled standards", "Compliance score", "Reports", `action="/server/administration/compliance/standards"`, `action="/server/administration/compliance/report"`, `name="csrf_token"`} {
		if !bytes.Contains(body, []byte(expected)) {
			t.Errorf("server-rendered compliance dashboard is missing %q", expected)
		}
	}
}

func TestTier2NoJavaScriptComplianceDashboard(t *testing.T) {
	ctx, cancel := newBrowserContext(t, true)
	defer cancel()
	e2eBrowserComplianceFlow(t, ctx)
}

func TestTier3FullBrowserComplianceDashboard(t *testing.T) {
	ctx, cancel := newBrowserContext(t, false)
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		cancel()
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, runtime.Enable, cdp.Empty{}); err != nil {
		cancel()
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, log.Enable, cdp.Empty{}); err != nil {
		cancel()
		t.Fatal(err)
	}
	consoleMessages := chromedp.Console(ctx)
	requestFailures := chromedp.Events(ctx, network.LoadingFailed)
	e2eBrowserComplianceFlow(t, ctx)
	cancel()

	var consoleErrors []string
	for message, err := range consoleMessages {
		if err != nil {
			break
		}
		if message.IsException() || message.Type == chromedp.ConsoleError {
			consoleErrors = append(consoleErrors, message.String())
		}
	}
	var failedRequests []string
	for event, err := range requestFailures {
		if err != nil {
			break
		}
		failedRequests = append(failedRequests, event.ErrorText)
	}
	if len(consoleErrors) > 0 {
		t.Errorf("compliance dashboard browser console errors: %s", strings.Join(consoleErrors, "; "))
	}
	if len(failedRequests) > 0 {
		t.Errorf("compliance dashboard browser requests failed: %s", strings.Join(failedRequests, "; "))
	}
}

func e2eBrowserComplianceFlow(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+e2eAdminLoginPath),
		chromedp.WaitVisible("#username"),
		chromedp.SetValue("#username", e2eAdminUsername),
		chromedp.SetValue("#password", e2eAdminPassword),
		chromedp.Submit("form[action$='/login']"),
		chromedp.WaitVisible("main h1.page-title"),
		chromedp.Navigate(browserBaseURL+"/server/administration/compliance"),
		chromedp.WaitVisible("#compliance-standards-heading"),
	); err != nil {
		t.Fatalf("open compliance dashboard: %v", err)
	}
	dashboardHTML, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatalf("read compliance dashboard: %v", err)
	}
	for _, expected := range []string{"Enabled standards", "Compliance score", "Reports", `action="/server/administration/compliance/standards"`, `action="/server/administration/compliance/report"`, `name="csrf_token"`} {
		if !strings.Contains(dashboardHTML, expected) {
			t.Errorf("compliance dashboard is missing %q", expected)
		}
	}
	if err := chromedp.Do(ctx,
		chromedp.Click("form[action$='/compliance/standards'] button[type=submit]"),
		chromedp.WaitVisible(".alert-success"),
	); err != nil {
		t.Fatalf("submit no-JavaScript compliance standard toggle: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click("form[action$='/compliance/standards'] button[type=submit]"),
		chromedp.WaitVisible(".alert-success"),
	); err != nil {
		t.Fatalf("restore compliance standard setting: %v", err)
	}
}

func e2eBrowserToastBehavior(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+"/server/help/mcp"),
		chromedp.WaitReady("#toast-container"),
	); err != nil {
		t.Fatalf("open MCP help toast region: %v", err)
	}
	for attribute, want := range map[string]string{"data-toast-duration": "3", "data-toast-warning-duration": "5"} {
		value, err := chromedp.Run(ctx, chromedp.AttributeValue("#toast-container", attribute))
		if err != nil || value.Value != want {
			t.Fatalf("toast %s = %q, %v; want %q", attribute, value.Value, err, want)
		}
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[string]("window.showToast('E2E toast behavior', 'success')")); err != nil {
		t.Fatalf("show client toast: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.WaitVisible("#toast-container .toast-success .toast-message")); err != nil {
		t.Fatalf("render client toast: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click("#toast-container .toast-success .toast-close")); err != nil {
		t.Fatalf("dismiss client toast: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(250*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	remaining, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("document.querySelector('#toast-container .toast-success') !== null"))
	if err != nil {
		t.Fatal(err)
	}
	if remaining {
		t.Fatal("dismissed toast remained in the document")
	}
}

func e2eBrowserCopyFeedback(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+"/server/help/mcp"),
		chromedp.WaitVisible("button[data-js-copy]"),
	); err != nil {
		t.Fatalf("open MCP help copy control: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click("button[data-js-copy]")); err != nil {
		t.Fatalf("copy MCP help value: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	copyState, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify((() => {
		const button = document.querySelector('button[data-js-copy]');
		const feedback = document.querySelector('[data-copy-feedback]');
		return {
			secure: window.isSecureContext,
			clipboard: Boolean(navigator.clipboard),
			copied: button.classList.contains('is-copied'),
			button: button.textContent,
			feedback: feedback ? feedback.textContent : '',
			appScript: Boolean(document.querySelector('script[src*="/static/js/app.js"]'))
		};
	})())`))
	if err != nil {
		t.Fatalf("inspect clipboard feedback state: %v", err)
	}
	var copyResult struct {
		Copied    bool   `json:"copied"`
		Button    string `json:"button"`
		Feedback  string `json:"feedback"`
		AppScript bool   `json:"appScript"`
	}
	if err := json.Unmarshal([]byte(copyState), &copyResult); err != nil {
		t.Fatalf("decode clipboard feedback state: %v", err)
	}
	if !copyResult.AppScript {
		t.Fatalf("MCP help page did not load the shared application script: %s", copyState)
	}
	copiedAttribute, err := chromedp.Run(ctx, chromedp.AttributeValue("button[data-js-copy]", "data-copied-label"))
	if err != nil {
		t.Fatal(err)
	}
	if copiedAttribute.Value == "" {
		t.Fatal("copy button has no translated success label")
	}
	failedAttribute, err := chromedp.Run(ctx, chromedp.AttributeValue("button[data-js-copy]", "data-copy-failed"))
	if err != nil {
		t.Fatal(err)
	}
	if failedAttribute.Value == "" {
		t.Fatal("copy button has no translated fallback message")
	}
	if !copyResult.Copied {
		if copyResult.Feedback != failedAttribute.Value {
			t.Fatalf("copy result feedback = %q, want copied state or fallback %q", copyResult.Feedback, failedAttribute.Value)
		}
		return
	}
	if !strings.Contains(copyResult.Button, copiedAttribute.Value) {
		t.Fatalf("copy button text = %q, want translated copied label %q", copyResult.Button, copiedAttribute.Value)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(2100*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	stillCopied, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("document.querySelector('button[data-js-copy]').classList.contains('is-copied')"))
	if err != nil {
		t.Fatal(err)
	}
	if stillCopied {
		t.Fatal("copied feedback did not reset after two seconds")
	}
}

func e2eAdminHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func e2eAdminRequest(t *testing.T, client *http.Client, method, endpoint string, body io.Reader) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	if body != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if closeErr != nil {
		t.Fatalf("close admin response body: %v", closeErr)
	}
	return response, content
}

func e2eBrowserAdminFlow(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := chromedp.Call(ctx, network.ClearBrowserCookies, cdp.Empty{}); err != nil {
		t.Fatalf("clear browser session before admin login: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserBaseURL+e2eAdminLoginPath), chromedp.WaitReady("body")); err != nil {
		t.Fatal(err)
	}
	initialURL, err := chromedp.Run(ctx, chromedp.Location())
	if err != nil {
		t.Fatal(err)
	}
	initialHTML, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(initialHTML, `id="username"`) {
		t.Fatalf("admin login page did not render at %s: %.500s", initialURL, initialHTML)
	}
	invalidCtx, cancelInvalid := context.WithTimeout(ctx, 15*time.Second)
	invalidErr := chromedp.Do(invalidCtx,
		chromedp.SendKeys("#username", "missing-admin"),
		chromedp.SendKeys("#password", "wrong-password"),
		chromedp.Submit("form[action$='/login']"),
		chromedp.WaitVisible(".alert-error"),
	)
	cancelInvalid()
	if invalidErr != nil {
		diagnosticCtx, cancelDiagnostic := context.WithTimeout(ctx, 2*time.Second)
		location, _ := chromedp.Run(diagnosticCtx, chromedp.Location())
		username, _ := chromedp.Run(diagnosticCtx, chromedp.Evaluate[string](`document.querySelector("#username")?.value || ""`))
		formValid, _ := chromedp.Run(diagnosticCtx, chromedp.Evaluate[bool](`document.querySelector("form")?.checkValidity() || false`))
		cancelDiagnostic()
		t.Fatalf("submit invalid admin credentials at %s (username=%q form_valid=%t): %v", location, username, formValid, invalidErr)
	}
	errorText, err := chromedp.Run(ctx, chromedp.TextContent(".alert-error"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errorText, "Invalid username or password") || strings.Contains(strings.ToLower(errorText), "user not found") {
		t.Fatalf("unexpected invalid-login message: %q", errorText)
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue("#username", e2eAdminUsername),
		chromedp.SetValue("#password", e2eAdminPassword),
		chromedp.Submit("form[action$='/login']"),
		chromedp.WaitVisible("main h1.page-title"),
	); err != nil {
		t.Fatalf("submit valid admin credentials: %v", err)
	}
	dashboardHeading, err := chromedp.Run(ctx, chromedp.TextContent("main h1.page-title"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dashboardHeading, "Admin Dashboard") {
		t.Fatalf("authenticated page heading = %q", dashboardHeading)
	}
	navigationCtx, cancelNavigation := context.WithTimeout(ctx, 20*time.Second)
	navigationErr := chromedp.Do(navigationCtx,
		chromedp.Navigate(browserBaseURL+"/server/administration/e2e-admin/notifications"),
		chromedp.WaitVisible("h1"),
	)
	cancelNavigation()
	if navigationErr != nil {
		location, _ := chromedp.Run(ctx, chromedp.Location())
		title, _ := chromedp.Run(ctx, chromedp.Title())
		heading, _ := chromedp.Run(ctx, chromedp.TextContent("h1"))
		diagnostics, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({readyState:document.readyState,headingVisible:(()=>{const element=document.querySelector("h1");if(!element)return false;const style=getComputedStyle(element);const rect=element.getBoundingClientRect();return style.display!=="none"&&style.visibility!=="hidden"&&rect.width>0&&rect.height>0})(),pendingResources:performance.getEntriesByType("resource").filter(resource=>resource.responseEnd===0).map(resource=>new URL(resource.name).pathname)})`))
		t.Fatalf("open admin notification center: %v (location %q, title %q, heading %q, diagnostics %s)", navigationErr, location, title, heading, diagnostics)
	}
	adminNotificationsHTML, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(adminNotificationsHTML, "No notifications") {
		t.Errorf("admin notification center is missing its empty state")
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+"/server/administration/e2e-admin/notifications/preferences"),
		chromedp.WaitVisible("h1"),
	); err != nil {
		t.Fatalf("open admin notification preferences: %v", err)
	}
	adminPreferencesHTML, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(adminPreferencesHTML, "Notification Preferences") {
		t.Errorf("admin notification preferences page is missing its heading")
	}
	if err := chromedp.Do(ctx,
		chromedp.Click("form[action*='/logout'] button[type=submit]"),
		chromedp.WaitVisible("#username"),
	); err != nil {
		t.Fatalf("submit admin logout form: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+e2eAdminDashboardPath),
		chromedp.WaitVisible("#username"),
	); err != nil {
		t.Fatalf("access dashboard after logout: %v", err)
	}
	currentURL, err := chromedp.Run(ctx, chromedp.Location())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(currentURL, e2eAdminLoginPath) {
		t.Fatalf("dashboard access after logout ended at %s, want login page", currentURL)
	}
}
