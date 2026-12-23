package handler

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestAddSubmitLoadingTextCoversLinkedSubmittersAndExemptsDialog(t *testing.T) {
	input := `<form id="search" method="get"><button type="submit">Search</button></form>` +
		`<button type="submit" form="search">External search</button>` +
		`<form id="dialog" method="dialog"><button type="submit">Close</button></form>` +
		`<form method="post"><button type="button">Cancel</button><input type="submit" value="Save"></form>`
	got := addSubmitLoadingText(input, "Submitting...")
	if strings.Count(got, `data-loading-text="Submitting..."`) != 3 {
		t.Fatalf("loading text controls = %d, want 3: %s", strings.Count(got, `data-loading-text="Submitting..."`), got)
	}
	dialogStart := strings.Index(got, `<form id="dialog"`)
	if dialogStart < 0 {
		t.Fatalf("dialog form is missing: %s", got)
	}
	dialogEnd := strings.Index(got[dialogStart:], `</form>`)
	if dialogEnd < 0 || strings.Contains(got[dialogStart:dialogStart+dialogEnd], `data-loading-text`) {
		t.Fatalf("dialog submit control received a loading state: %s", got)
	}
	if !strings.Contains(got, `<button type="button">Cancel</button>`) {
		t.Fatalf("non-submit button changed: %s", got)
	}
}

func TestInsertCSRFFieldsAddsOneTokenToEachForm(t *testing.T) {
	input := `<form method="post" action="/first"><button>Submit</button></form>` +
		`<form method="post" action="/second"><input type="hidden" name="csrf_token" value="existing"></form>`
	got := insertCSRFFields(input, "signed-token")
	if strings.Count(got, `name="csrf_token"`) != 2 {
		t.Fatalf("token field count = %d, want 2: %s", strings.Count(got, `name="csrf_token"`), got)
	}
	if !strings.Contains(got, `value="signed-token"`) || !strings.Contains(got, `value="existing"`) {
		t.Fatalf("expected inserted and existing token fields in output: %s", got)
	}
}

func TestInsertCSRFFieldsEscapesToken(t *testing.T) {
	got := insertCSRFFields(`<form method="post"></form>`, `"&<token>`)
	if !strings.Contains(got, `value="&#34;&amp;&lt;token&gt;"`) {
		t.Fatalf("token was not HTML escaped: %s", got)
	}
}

func TestInsertCSRFFieldsWithoutTokenLeavesDocumentUnchanged(t *testing.T) {
	input := `<form method="post"><button>Submit</button></form>`
	if got := insertCSRFFields(input, ""); got != input {
		t.Fatalf("document changed without a token: %s", got)
	}
}

func TestInsertCSRFFieldsLeavesGetFormsAlone(t *testing.T) {
	input := `<form method="get"><button>Search</button></form>`
	if got := insertCSRFFields(input, "signed-token"); got != input {
		t.Fatalf("GET form received a CSRF token: %s", got)
	}
}

func TestCSRFTokenFromEmbeddedTemplateData(t *testing.T) {
	type pageData struct {
		BaseTemplateData
	}
	got := csrfTokenFromTemplateData(pageData{BaseTemplateData: BaseTemplateData{CSRFToken: "embedded-token"}})
	if got != "embedded-token" {
		t.Fatalf("csrfTokenFromTemplateData() = %q, want embedded-token", got)
	}
}

func TestInsertFormSubmissionFieldsAddsCSRFAndLoadingTextWithoutReplayFields(t *testing.T) {
	input := `<form method="post"><input name="csrf_token" value="existing"><button type="submit">Save</button></form>` +
		`<form method="post"><input type="hidden" name="step" value="submit"><button type="submit">Review</button></form>` +
		`<form method="get"><button>Search</button></form>` +
		`<form method="dialog"><button>Close</button></form>`
	got := insertFormSubmissionFields(input, "csrf-value", "Submitting...")
	if strings.Contains(got, "submit_id") {
		t.Fatalf("rendered form contains a replay field: %s", got)
	}
	if strings.Count(got, `name="csrf_token"`) != 2 || strings.Count(got, `value="existing"`) != 1 {
		t.Fatalf("existing CSRF field was changed or duplicated: %s", got)
	}
	if strings.Count(got, `data-loading-text="Submitting..."`) != 3 {
		t.Fatalf("loading text was not added to each non-dialog submit control: %s", got)
	}
}

func TestSubmissionReplayWaitsAndReplaysIdenticalResponse(t *testing.T) {
	store := newSubmissionReplayStore()
	var actions atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	handler := store.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actions.Add(1)
		close(started)
		<-release
		w.Header().Set("X-Result", "saved")
		_, _ = w.Write([]byte("saved"))
	}), nil)
	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader("value=same"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- post() }()
	<-started
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondDone <- post() }()
	close(release)
	first, second := <-firstDone, <-secondDone
	if first.Code != http.StatusOK || second.Code != first.Code || second.Header().Get("X-Result") != "saved" || second.Body.String() != "saved" {
		t.Fatalf("responses = (%d,%q) and (%d,%q), expected matching saved results", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	if actions.Load() != 1 {
		t.Fatalf("action count = %d, want 1", actions.Load())
	}
}

func TestSubmissionReplayReplaysCompletedResponseWithinRetention(t *testing.T) {
	store := newSubmissionReplayStore()
	var actions atomic.Int32
	handler := store.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		actions.Add(1)
		w.Header().Set("X-Result", "complete")
		_, _ = w.Write([]byte("complete"))
	}), nil)
	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader("value=same"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first, second := post(), post()
	if first.Code != second.Code || first.Header().Get("X-Result") != second.Header().Get("X-Result") || first.Body.String() != second.Body.String() {
		t.Fatalf("completed replay differs: first=%d %q, second=%d %q", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	if actions.Load() != 1 {
		t.Fatalf("completed action ran %d times, want 1", actions.Load())
	}
}

func TestSubmissionReplayCapturesRecoveredPanicResponse(t *testing.T) {
	store := newSubmissionReplayStore()
	var actions atomic.Int32
	inner := RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		actions.Add(1)
		panic("form handler failed")
	}))
	handler := store.Middleware(inner, nil)
	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader("value=same"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first, second := post(), post()
	if first.Code != http.StatusInternalServerError || second.Code != first.Code || second.Body.String() != first.Body.String() || second.Header().Get("Content-Type") != first.Header().Get("Content-Type") {
		t.Fatalf("panic responses differ: first=%d %q, second=%d %q", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	if actions.Load() != 1 {
		t.Fatalf("panicking action ran %d times, want 1", actions.Load())
	}
}

func TestSubmissionReplaySeparatesBodyPathAndSession(t *testing.T) {
	store := newSubmissionReplayStore()
	var actions atomic.Int32
	handler := store.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("action"))
		actions.Add(1)
	}), nil)
	post := func(path, body, session string) {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "user_session", Value: session})
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	post("/users/settings", "value=one", "session-one")
	post("/users/settings", "value=two", "session-one")
	post("/users/preferences", "value=one", "session-one")
	post("/users/settings", "value=one", "session-two")
	if actions.Load() != 4 {
		t.Fatalf("actions = %d, want 4 distinct submissions", actions.Load())
	}
}

func TestSubmissionReplayReturnsTheOriginalDuplicateResponse(t *testing.T) {
	store := newSubmissionReplayStore()
	var actions atomic.Int32
	handler := store.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		actions.Add(1)
		w.Header().Set("Location", "/completed")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = w.Write([]byte("completed once"))
	}), nil)
	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader("theme=dark"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	first := post()
	duplicate := post()
	if actions.Load() != 1 {
		t.Fatalf("submission action count = %d, want 1", actions.Load())
	}
	if duplicate.Code != first.Code || duplicate.Header().Get("Location") != first.Header().Get("Location") || duplicate.Body.String() != first.Body.String() {
		t.Fatalf("duplicate response = (%d, %q, %q), want original (%d, %q, %q)", duplicate.Code, duplicate.Header().Get("Location"), duplicate.Body.String(), first.Code, first.Header().Get("Location"), first.Body.String())
	}
}

func TestSubmissionReplayExpiresAfterFiveSeconds(t *testing.T) {
	store := newSubmissionReplayStore()
	now := time.Now().UTC()
	entry, first, err := store.begin("key", now)
	if err != nil || !first {
		t.Fatalf("begin() = (%t, %v), want a new entry", first, err)
	}
	store.finish(entry, http.StatusSeeOther, http.Header{"Location": []string{"/done"}}, nil, now)
	_, first, err = store.begin("key", now.Add(submitReplayRetention+time.Second))
	if err != nil || !first {
		t.Fatalf("begin after retention = (%t, %v), want fresh entry", first, err)
	}
}

func TestTrackingNoscriptFollowsToastRegionBeforeApplicationScript(t *testing.T) {
	newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	data := BaseTemplateData{
		Lang: "en", Direction: "ltr", Theme: "dark", SiteName: "Cassocial",
		TrackingNoscript: template.HTML(`<noscript id="tracking-pixel"></noscript>`),
		T:                func(key string) string { return key },
	}
	renderTemplateStatusRequest(response, request, "home", data, http.StatusOK)
	body := response.Body.String()
	toast := strings.Index(body, `id="toast-container"`)
	pixel := strings.Index(body, `id="tracking-pixel"`)
	appScript := strings.Index(body, `js/app.js`)
	if toast < 0 || pixel < 0 || appScript < 0 || toast >= pixel || pixel >= appScript {
		t.Fatalf("tracking pixel order = toast %d, pixel %d, app script %d", toast, pixel, appScript)
	}
}

func TestHomepageOfflineCacheUsesPreferenceVariantAndRejectsSessionCookies(t *testing.T) {
	rt := newTestRouter(t)
	if err := rt.db.SetSetting("initialized", "true"); err != nil {
		t.Fatal(err)
	}
	handler := rt.Handler()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	variant := response.Header().Get("X-Offline-Variant")
	if response.Code != http.StatusOK || response.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("anonymous homepage offline headers = %d, %q", response.Code, response.Header().Get("X-Offline-Cache"))
	}
	if strings.Count(variant, ".") != 2 || !strings.Contains(variant, ".fr.") {
		t.Fatalf("offline variant = %q, want theme.lang.consent with French language", variant)
	}
	if !strings.Contains(response.Body.String(), `name="offline-variant" content="`+variant+`"`) {
		t.Fatal("public homepage is missing its offline variant metadata")
	}
	for _, name := range []string{"offline-unavailable-title", "offline-unavailable-heading", "offline-unavailable-message"} {
		if !strings.Contains(response.Body.String(), `name="`+name+`" content="`) {
			t.Errorf("public homepage is missing %s metadata", name)
		}
	}
	for _, attribute := range []string{"data-update-available", "data-update-now", "data-update-later"} {
		marker := attribute + `="`
		start := strings.Index(response.Body.String(), marker)
		if start < 0 {
			t.Fatalf("homepage banner dock is missing translated %s label", attribute)
		}
		start += len(marker)
		end := strings.IndexByte(response.Body.String()[start:], '"')
		if end <= 0 {
			t.Fatalf("homepage banner dock has an empty %s label", attribute)
		}
	}
	if vary := strings.Join(response.Header().Values("Vary"), ","); !strings.Contains(vary, "Cookie") || !strings.Contains(vary, "Accept-Language") {
		t.Fatalf("offline homepage Vary = %q", vary)
	}

	privateRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	privateRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "session-placeholder"})
	privateResponse := httptest.NewRecorder()
	handler.ServeHTTP(privateResponse, privateRequest)
	if privateResponse.Header().Get("X-Offline-Cache") != "" || privateResponse.Header().Get("X-Offline-Variant") != "" {
		t.Fatal("homepage with a session cookie was marked public for offline caching")
	}
}

func TestHomepageRendersOnlyDeclaredSectionsAndActions(t *testing.T) {
	rt := newTestRouter(t)
	if err := rt.db.SetSetting("initialized", "true"); err != nil {
		t.Fatal(err)
	}
	rt.cfg.Server.Branding.Tagline = config.LocalizedText{Scalar: "Profiles owned by you"}
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	body := response.Body.String()
	for _, expected := range []string{
		`<main id="main-content" class="site-main page-home">`,
		`<header class="page-header page-header--hero text-center stack">`,
		`<h1 class="page-title">Cassocial</h1>`,
		`<p class="page-lead">Profiles owned by you</p>`,
		`<section class="stack" id="homepage-section-explore" aria-labelledby="homepage-section-title-explore">`,
		`<h2 class="text-center" id="homepage-section-title-explore">`,
		`id="homepage-item-explore-about" href="/server/about"`,
		`id="homepage-item-explore-help" href="/server/help"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("homepage is missing %q", expected)
		}
	}
	if strings.Count(body, `<h1 class="page-title">`) != 1 || strings.Count(body, `class="hub-link"`) != 2 {
		t.Fatalf("homepage structure has unexpected title or item count")
	}
	if strings.Contains(body, `class="section-card`) {
		t.Fatal("homepage section is wrapped in a card")
	}
	for _, forbidden := range []string{"Why Cassocial?", "Self-Hosted", "Customizable", "Analytics", "API v1.0 - Live"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("homepage contains content outside the declared sections: %q", forbidden)
		}
	}
}

func TestHomepageFallsBackToProjectDescriptionWithoutBrandingTagline(t *testing.T) {
	router := newTestRouter(t)
	if err := router.db.SetSetting("initialized", "true"); err != nil {
		t.Fatal(err)
	}
	router.cfg.Server.Branding.Tagline = config.LocalizedText{}
	router.cfg.Cassocial.SiteDescription = "An unrelated configured site description"
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), config.ProjectDescription) {
		t.Fatalf("homepage description fallback = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), router.cfg.Cassocial.SiteDescription) {
		t.Fatal("homepage used server.site_description instead of the project description fallback")
	}
}

func TestCredentialCopyControlsReadOnlyVisibleValues(t *testing.T) {
	newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	translate := func(key string) string { return key }
	for _, test := range []struct {
		name       string
		page       string
		data       any
		credential string
	}{
		{
			name:       "setup password",
			page:       "setup",
			data:       BaseTemplateData{SiteName: "Cassocial", Lang: "en", Direction: "ltr", Theme: "dark", AdminPath: "admin", Step: 1, TotalSteps: 3, SetupVerified: true, SetupGeneratedPassword: "visible-password", T: translate},
			credential: "visible-password",
		},
		{
			name:       "setup token",
			page:       "setup",
			data:       BaseTemplateData{SiteName: "Cassocial", Lang: "en", Direction: "ltr", Theme: "dark", AdminPath: "admin", Step: 3, TotalSteps: 6, SetupVerified: true, SetupAPIToken: "visible-token", T: translate},
			credential: "visible-token",
		},
		{
			name:       "new user token",
			page:       "user_tokens",
			data:       userTokenPageData{BaseTemplateData: BaseTemplateData{SiteName: "Cassocial", Lang: "en", Direction: "ltr", Theme: "dark", T: translate}, NewToken: "visible-user-token"},
			credential: "visible-user-token",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			renderTemplateStatusRequest(response, request, test.page, test.data, http.StatusOK)
			body := response.Body.String()
			if !strings.Contains(body, test.credential) || !strings.Contains(body, `class="copy-value`) {
				t.Fatalf("credential is not displayed in a copy-value: %s", body)
			}
			if strings.Contains(body, `data-copy="`+test.credential+`"`) {
				t.Fatalf("credential was placed in a data-copy attribute")
			}
		})
	}
}
