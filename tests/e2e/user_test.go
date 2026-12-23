//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

func TestTier1SSRUserDashboardAndProfileEditor(t *testing.T) {
	client := e2eAdminHTTPClient(t)
	loginUserWithHTTP(t, client)
	response, body := e2eAdminRequest(t, client, http.MethodGet, baseURL+"/users/", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("user dashboard status = %d, want 200", response.StatusCode)
	}
	for _, expected := range []string{"<title>Dashboard | Cassocial</title>", "Your Profiles", profileName, "/users/profiles/" + profileID} {
		if !strings.Contains(string(body), expected) {
			t.Errorf("SSR user dashboard is missing %q", expected)
		}
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/users/notifications", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("user notification center status = %d, want 200", response.StatusCode)
	}
	for _, expected := range []string{"<title>Notifications | Cassocial</title>", "No notifications", "View all notifications"} {
		if !strings.Contains(string(body), expected) {
			t.Errorf("SSR user notification page is missing %q", expected)
		}
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/users/profiles/"+profileID+"/links", nil)
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), linkTitle) {
		t.Fatalf("profile links page status = %d or fixture link missing", response.StatusCode)
	}
	response, body = e2eAdminRequest(t, client, http.MethodGet, baseURL+"/users/profiles/"+profileID, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("profile editor status = %d, want 200", response.StatusCode)
	}
	for _, expected := range []string{"display_name", "slug", profileName, "csrf_token"} {
		if !strings.Contains(string(body), expected) {
			t.Errorf("SSR profile editor is missing %q", expected)
		}
	}
}

func TestTier2NoJavaScriptUserDashboardAndProfileEditor(t *testing.T) {
	ctx, cancel := newBrowserContext(t, true)
	defer cancel()
	e2eBrowserUserDashboardAndProfileEditor(t, ctx)
}

func TestTier3FullBrowserUserDashboardAndProfileEditor(t *testing.T) {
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
	e2eBrowserUserDashboardAndProfileEditor(t, ctx)
	cancel()
	for message, err := range consoleMessages {
		if err != nil {
			break
		}
		if message.IsException() || message.Type == chromedp.ConsoleError {
			t.Errorf("user browser console error: %s", message.String())
		}
	}
	for event, err := range requestFailures {
		if err != nil {
			break
		}
		t.Errorf("failed user browser request: %s", event.ErrorText)
	}
}

func loginUserWithHTTP(t *testing.T, client *http.Client) {
	t.Helper()
	response, body := e2eAdminRequest(t, client, http.MethodGet, baseURL+e2eAdminLoginPath, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("user login page status = %d, want 200", response.StatusCode)
	}
	token := e2eCSRFTokenPattern.FindSubmatch(body)
	if len(token) != 2 {
		t.Fatal("user login page did not contain a CSRF token")
	}
	form := url.Values{
		"username":   {"e2e-user"},
		"password":   {"E2E-User-Password-482!"},
		"csrf_token": {string(token[1])},
	}
	response, body = e2eAdminRequest(t, client, http.MethodPost, baseURL+e2eAdminLoginPath, strings.NewReader(form.Encode()))
	if response.StatusCode != http.StatusSeeOther || !strings.HasPrefix(response.Header.Get("Location"), "/users") {
		t.Fatalf("user login response = %d %q, want redirect to /users (request=%s csrf_failure=%t invalid_credentials=%t)",
			response.StatusCode, response.Header.Get("Location"), response.Request.URL,
			strings.Contains(string(body), `"error": "CSRF_FAILED"`), strings.Contains(string(body), "Invalid username or password"))
	}
}

func e2eBrowserUserDashboardAndProfileEditor(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := chromedp.Call(ctx, network.ClearBrowserCookies, cdp.Empty{}); err != nil {
		t.Fatalf("clear browser cookies before user login: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+e2eAdminLoginPath),
		chromedp.WaitReady("body"),
		chromedp.SendKeys(`input[name="username"]`, "e2e-user"),
		chromedp.SendKeys(`input[name="password"]`, "E2E-User-Password-482!"),
		chromedp.Submit(`form[action$="/login"]`),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("submit user login: %v", err)
	}
	location := ""
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		location, err = chromedp.Run(ctx, chromedp.Location())
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(location, browserBaseURL+"/users") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.HasPrefix(location, browserBaseURL+"/users") {
		pageText, _ := chromedp.Run(ctx, chromedp.Evaluate[string]("document.body.innerText"))
		t.Fatalf("user login location = %q, want /users; page text: %q", location, pageText)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+"/users/notifications"),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("open user notification center: %v", err)
	}
	notificationsHTML, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"<title>Notifications | Cassocial</title>", ">Notifications</h1>", "No notifications"} {
		if !strings.Contains(notificationsHTML, expected) {
			t.Errorf("user notification center is missing %q", expected)
		}
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+"/users/profiles/"+profileID+"/links"),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatalf("open profile links page: %v", err)
	}
	linksHTML, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(linksHTML, linkTitle) {
		t.Errorf("browser profile links page is missing %q", linkTitle)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserBaseURL+"/users/profiles/"+profileID),
		chromedp.WaitReady("body"),
		chromedp.WaitVisible(`input[name="display_name"]`),
	); err != nil {
		t.Fatalf("open profile editor: %v", err)
	}
	html, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{profileName, `name="display_name"`, `name="csrf_token"`} {
		if !strings.Contains(html, expected) {
			t.Errorf("browser profile editor is missing %q", expected)
		}
	}
}
