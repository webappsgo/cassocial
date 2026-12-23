package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestPublicAnalyticsStoresGeoIPCountryWithoutRawAddress(t *testing.T) {
	public, profiles, links, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "geoip-analytics", "geoip-analytics@cassocial.invalid")
	profileID := createTestProfile(t, profiles, userID, "geoip-analytics")
	linkID := createTestLink(t, links, userID, profileID)
	public.geoIPCountryCode = func(ip string) (string, error) {
		if ip != "8.8.8.8" {
			t.Fatalf("GeoIP lookup address = %q, want public client address", ip)
		}
		return "US", nil
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "8.8.8.8:4321"
	public.trackView(request, profileID)
	public.trackClick(request, profileID, linkID)

	rows, err := db.Query(`SELECT country, ip_hash FROM analytics WHERE event_type IN ('view', 'click') ORDER BY event_type`)
	if err != nil {
		t.Fatalf("read tracked analytics: %v", err)
	}
	defer func() { _ = rows.Close() }()
	count := 0
	for rows.Next() {
		var country, ipHash string
		if err := rows.Scan(&country, &ipHash); err != nil {
			t.Fatalf("scan tracked analytics: %v", err)
		}
		count++
		if country != "US" {
			t.Errorf("country = %q, want US", country)
		}
		if ipHash == "8.8.8.8" || strings.Contains(ipHash, "8.8.8.8") {
			t.Errorf("raw client address was stored instead of its hash: %q", ipHash)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate tracked analytics: %v", err)
	}
	if count != 2 {
		t.Fatalf("tracked analytics records = %d, want view and click records", count)
	}
}

func newTestPublicHandlers(t *testing.T) (*PublicHandlers, *ProfileHandlers, *LinkHandlers, *store.DB) {
	t.Helper()

	ph, db := newTestProfileHandlers(t)
	lh := NewLinkHandlers(db)
	pub := NewPublicHandlers(db)

	return pub, ph, lh, db
}

func TestGetPublicProfile_NotFound(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/nonexistent", nil)
	req.SetPathValue("username", "nonexistent")

	rr := httptest.NewRecorder()
	pub.GetPublicProfile(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("GetPublicProfile with nonexistent slug returned %d, want %d", rr.Code, http.StatusNotFound)
	}
}

func TestGetPublicProfile_PublicProfile(t *testing.T) {
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "pubprofileuser", "pubprofile@cassocial.invalid")
	createTestProfile(t, ph, userID, "pubslug")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/pubslug", nil)
	req.SetPathValue("username", "pubslug")

	rr := httptest.NewRecorder()
	pub.GetPublicProfile(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetPublicProfile with public profile returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if slug, _ := resp["slug"].(string); slug != "pubslug" {
		t.Errorf("expected slug=pubslug, got %q", slug)
	}
	for _, field := range []string{"user_id", "custom_domain", "view_count", "analytics_enabled", "domain_verified", "created_at"} {
		if _, ok := resp[field]; ok {
			t.Errorf("public profile response exposed private or internal field %q", field)
		}
	}
}

func TestUserPrivacyHidesPublicLinkProfile(t *testing.T) {
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "privateaccount", "privateaccount@cassocial.invalid")
	createTestProfile(t, ph, userID, "account-private-slug")
	if _, err := db.ExecR(`UPDATE users SET visibility = ? WHERE id = ?`, "private", userID); err != nil {
		t.Fatalf("set private account visibility: %v", err)
	}

	for _, route := range []struct {
		name    string
		path    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{name: "profile", path: "/api/v1/profiles/account-private-slug", handler: pub.GetPublicProfile},
		{name: "links", path: "/api/v1/profiles/account-private-slug/links", handler: pub.GetPublicProfileLinks},
	} {
		t.Run(route.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, route.path, nil)
			req.SetPathValue("username", "account-private-slug")
			rr := httptest.NewRecorder()
			route.handler(rr, req)
			if rr.Code != http.StatusNotFound {
				t.Fatalf("public access to private account returned %d, want 404", rr.Code)
			}
		})
	}

	ownerReq := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/account-private-slug", nil)
	ownerReq.SetPathValue("username", "account-private-slug")
	ownerReq = withUserID(ownerReq, userID)
	ownerResponse := httptest.NewRecorder()
	pub.GetPublicProfile(ownerResponse, ownerReq)
	if ownerResponse.Code != http.StatusOK {
		t.Fatalf("owner access to private account returned %d, want 200", ownerResponse.Code)
	}
}

func TestUserPrivacyHidesRootLinkProfile(t *testing.T) {
	_, profileHandlers, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "privatehtmlaccount", "privatehtml@cassocial.invalid")
	createTestProfile(t, profileHandlers, userID, "private-html-profile")
	if _, err := db.ExecR(`UPDATE users SET visibility = ? WHERE id = ?`, "private", userID); err != nil {
		t.Fatalf("set private account visibility: %v", err)
	}

	rt := &Router{db: db, cfg: &config.Config{}}
	req := httptest.NewRequest(http.MethodGet, "/private-html-profile", nil)
	req.SetPathValue("slug", "private-html-profile")
	response := httptest.NewRecorder()
	rt.serveProfilePage(response, req)
	if response.Code != http.StatusNotFound {
		t.Fatalf("public root profile route returned %d, want 404", response.Code)
	}
}

func TestPublicUserProfileAPIAndTextFilterPrivateFields(t *testing.T) {
	_, _, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "publicaccount", "private-address@cassocial.invalid")
	settings, err := db.GetUserSettings(userID)
	if err != nil {
		t.Fatalf("GetUserSettings: %v", err)
	}
	settings.Account.DisplayName = "Public Name"
	settings.Account.Bio = "A public profile"
	if err := db.UpdateUserSettings(userID, settings); err != nil {
		t.Fatalf("UpdateUserSettings: %v", err)
	}

	rt := &Router{db: db}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/publicaccount", nil)
	request.SetPathValue("username", "publicaccount")
	response := httptest.NewRecorder()
	rt.getPublicUserProfile(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("public user profile returned %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode public profile: %v", err)
	}
	data, ok := body["data"].(map[string]any)
	if !ok || data["username"] != "publicaccount" || data["display_name"] != "Public Name" {
		t.Fatalf("public profile fields missing: %#v", body)
	}
	if _, ok := data["id"].(float64); !ok {
		t.Fatalf("public profile account ID has type %T, want JSON number", data["id"])
	}
	if _, ok := data["email"]; ok {
		t.Fatal("public profile exposed the account email")
	}

	frontendJSONRequest := httptest.NewRequest(http.MethodGet, "/users/publicaccount", nil)
	frontendJSONRequest.SetPathValue("username", "publicaccount")
	frontendJSONRequest.Header.Set("Accept", "application/json")
	frontendJSONResponse := httptest.NewRecorder()
	rt.servePublicUserProfile(frontendJSONResponse, frontendJSONRequest)
	var frontendJSONBody map[string]any
	if err := json.Unmarshal(frontendJSONResponse.Body.Bytes(), &frontendJSONBody); err != nil {
		t.Fatalf("decode frontend JSON profile: %v", err)
	}
	if frontendJSONResponse.Code != http.StatusOK || frontendJSONBody["data"] == nil {
		t.Fatalf("frontend JSON profile = %d, %s", frontendJSONResponse.Code, frontendJSONResponse.Body.String())
	}

	frontendTextRequest := httptest.NewRequest(http.MethodGet, "/users/publicaccount", nil)
	frontendTextRequest.SetPathValue("username", "publicaccount")
	frontendTextRequest.Header.Set("Accept", "text/plain")
	frontendTextResponse := httptest.NewRecorder()
	rt.servePublicUserProfile(frontendTextResponse, frontendTextRequest)
	if frontendTextResponse.Code != http.StatusOK || !strings.HasPrefix(frontendTextResponse.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("frontend text profile = %d, %q, %q", frontendTextResponse.Code, frontendTextResponse.Header().Get("Content-Type"), frontendTextResponse.Body.String())
	}
	settings.Privacy.ShowEmail = true
	if err := db.UpdateUserSettings(userID, settings); err != nil {
		t.Fatalf("enable public email setting: %v", err)
	}
	optInRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/publicaccount", nil)
	optInRequest.SetPathValue("username", "publicaccount")
	optInResponse := httptest.NewRecorder()
	rt.getPublicUserProfile(optInResponse, optInRequest)
	var optInBody map[string]any
	if err := json.Unmarshal(optInResponse.Body.Bytes(), &optInBody); err != nil {
		t.Fatalf("decode opted-in public profile: %v", err)
	}
	optInData, ok := optInBody["data"].(map[string]any)
	if !ok || optInData["email"] != "private-address@cassocial.invalid" {
		t.Fatalf("explicit email visibility setting was not applied: %#v", optInBody)
	}

	textRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/publicaccount.txt", nil)
	textRequest.SetPathValue("username", "publicaccount")
	textResponse := httptest.NewRecorder()
	rt.getPublicUserProfileText(textResponse, textRequest)
	if textResponse.Code != http.StatusOK || !strings.HasPrefix(textResponse.Header().Get("Content-Type"), "text/plain") || strings.Contains(textResponse.Body.String(), "<html") {
		t.Fatalf("plain-text public profile response = %d, %q, %q", textResponse.Code, textResponse.Header().Get("Content-Type"), textResponse.Body.String())
	}
	for _, line := range strings.Split(textResponse.Body.String(), "\n") {
		if strings.HasPrefix(line, "Created: ") && strings.HasSuffix(line, "Z") {
			t.Fatalf("plain-text public profile timestamp uses a machine layout: %q", line)
		}
	}
}

func TestPublicUserProfileAPIHidesPrivateAccount(t *testing.T) {
	_, _, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "privatepublicapi", "hidden@cassocial.invalid")
	if _, err := db.ExecR(`UPDATE users SET visibility = ? WHERE id = ?`, "private", userID); err != nil {
		t.Fatalf("set private account visibility: %v", err)
	}
	rt := &Router{db: db}

	publicRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/privatepublicapi", nil)
	publicRequest.SetPathValue("username", "privatepublicapi")
	publicResponse := httptest.NewRecorder()
	rt.getPublicUserProfile(publicResponse, publicRequest)
	if publicResponse.Code != http.StatusNotFound {
		t.Fatalf("public lookup of a private account returned %d, want 404", publicResponse.Code)
	}

	ownerRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/privatepublicapi", nil)
	ownerRequest.SetPathValue("username", "privatepublicapi")
	ownerRequest = withUserID(ownerRequest, userID)
	ownerResponse := httptest.NewRecorder()
	rt.getPublicUserProfile(ownerResponse, ownerRequest)
	if ownerResponse.Code != http.StatusOK {
		t.Fatalf("owner lookup of own private profile returned %d, want 200", ownerResponse.Code)
	}
}

func TestGetPublicProfile_PrivateProfile(t *testing.T) {
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "privprofileuser", "privprofile@cassocial.invalid")

	// Create a private profile (is_public = false).
	body := map[string]interface{}{
		"slug":         "privateslug",
		"display_name": "Private Profile",
		"is_public":    false,
	}
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/profiles", new(stringer))
	req.Body = toReadCloser(data)
	req.Header.Set("Content-Type", "application/json")
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ph.CreateProfile(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("CreateProfile (private) returned %d; body: %s", rr.Code, rr.Body.String())
	}

	// Public access must be denied.
	pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/privateslug", nil)
	pubReq.SetPathValue("username", "privateslug")

	pubRR := httptest.NewRecorder()
	pub.GetPublicProfile(pubRR, pubReq)

	if pubRR.Code != http.StatusNotFound {
		t.Errorf("GetPublicProfile for private profile returned %d, want %d", pubRR.Code, http.StatusNotFound)
	}

	ownerReq := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/privateslug", nil)
	ownerReq.SetPathValue("username", "privateslug")
	ownerReq = withUserID(ownerReq, userID)
	ownerRR := httptest.NewRecorder()
	pub.GetPublicProfile(ownerRR, ownerReq)
	if ownerRR.Code != http.StatusOK {
		t.Errorf("GetPublicProfile for profile owner returned %d, want %d", ownerRR.Code, http.StatusOK)
	}
}

func TestGetPublicProfile_EmptyUsername(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/", nil)
	req.SetPathValue("username", "")

	rr := httptest.NewRecorder()
	pub.GetPublicProfile(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("GetPublicProfile with empty username returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestGetPublicProfileLinks_NotFound(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/noone/links", nil)
	req.SetPathValue("username", "noone")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileLinks(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("GetPublicProfileLinks with nonexistent slug returned %d, want %d", rr.Code, http.StatusNotFound)
	}
}

func TestGetPublicProfileLinks_PublicProfile(t *testing.T) {
	pub, ph, lh, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "publinksuser", "publinks@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "publiclinksslug")
	createTestLink(t, lh, userID, profileID)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/publiclinksslug/links", nil)
	req.SetPathValue("username", "publiclinksslug")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileLinks(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetPublicProfileLinks returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}

	var links []map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&links); err != nil {
		t.Fatalf("decode links: %v", err)
	}
	if len(links) != 1 {
		t.Errorf("expected 1 link, got %d", len(links))
	}
	for _, field := range []string{"id", "profile_id", "service_id", "click_count", "created_at", "updated_at"} {
		if _, ok := links[0][field]; ok {
			t.Errorf("public link response exposed private or internal field %q", field)
		}
	}
}

func TestGetPublicProfileQR_Valid(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "qrpublicuser", "qrpublic@cassocial.invalid")
	createTestProfile(t, ph, userID, "qrpublicslug")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/qrpublicslug/qr", nil)
	req.SetPathValue("username", "qrpublicslug")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileQR(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetPublicProfileQR returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); got != "image/png" {
		t.Errorf("GetPublicProfileQR Content-Type = %q, want image/png", got)
	}
	if !strings.HasPrefix(rr.Body.String(), "\x89PNG\r\n\x1a\n") {
		t.Error("GetPublicProfileQR response is not a PNG image")
	}
}

func TestGetPublicProfileQR_NotFound(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/nobody/qr", nil)
	req.SetPathValue("username", "nobody")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileQR(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("GetPublicProfileQR for nonexistent slug returned %d, want %d", rr.Code, http.StatusNotFound)
	}
}

func TestTrackLinkClick_NotFound(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/link/badid/click", nil)
	req.SetPathValue("id", "badid")

	rr := httptest.NewRecorder()
	pub.TrackLinkClick(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("TrackLinkClick for nonexistent link returned %d, want %d", rr.Code, http.StatusNotFound)
	}
}

func TestTrackLinkClick_ActiveLink(t *testing.T) {
	pub, ph, lh, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "trackclickuser", "trackclick@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "trackclickslug")
	linkID := createTestLink(t, lh, userID, profileID)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/link/"+linkID+"/click", nil)
	req.SetPathValue("id", linkID)

	rr := httptest.NewRecorder()
	pub.TrackLinkClick(rr, req)

	// Should redirect (307).
	if rr.Code != http.StatusTemporaryRedirect {
		t.Errorf("TrackLinkClick returned %d, want %d; body: %s",
			rr.Code, http.StatusTemporaryRedirect, rr.Body.String())
	}
	location := rr.Header().Get("Location")
	if location != "https://example.com" {
		t.Errorf("TrackLinkClick redirect location = %q, want https://example.com", location)
	}
}

func TestGetPublicProfileQR_EmptyUsername(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles//qr", nil)
	req.SetPathValue("username", "")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileQR(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("GetPublicProfileQR with empty username returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestGetPublicProfileQR_PrivateProfile(t *testing.T) {
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "qrprivateuser", "qrprivate@cassocial.invalid")

	body := map[string]interface{}{
		"slug":         "qrprivateslug",
		"display_name": "Private QR Profile",
		"is_public":    false,
	}
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/profiles", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req = withUserID(req, userID)
	rr := httptest.NewRecorder()
	ph.CreateProfile(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("CreateProfile (private) returned %d; body: %s", rr.Code, rr.Body.String())
	}

	pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/qrprivateslug/qr", nil)
	pubReq.SetPathValue("username", "qrprivateslug")
	pubRR := httptest.NewRecorder()
	pub.GetPublicProfileQR(pubRR, pubReq)

	if pubRR.Code != http.StatusNotFound {
		t.Errorf("GetPublicProfileQR for private profile returned %d, want %d", pubRR.Code, http.StatusNotFound)
	}
}

func TestGetPublicProfileQR_QRDisabled(t *testing.T) {
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "qrdisableduser", "qrdisabled@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "qrdisabledslug")

	// Disable QR code on the profile.
	_, err := db.Exec("UPDATE profiles SET qr_code_enabled = 0 WHERE id = ?", profileID)
	if err != nil {
		t.Fatalf("disabling QR code: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/qrdisabledslug/qr", nil)
	req.SetPathValue("username", "qrdisabledslug")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileQR(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("GetPublicProfileQR with QR disabled returned %d, want %d; body: %s",
			rr.Code, http.StatusForbidden, rr.Body.String())
	}
}

func TestTrackLinkClick_EmptyID(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/link//click", nil)
	req.SetPathValue("id", "")

	rr := httptest.NewRecorder()
	pub.TrackLinkClick(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("TrackLinkClick with empty ID returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestTrackLinkClick_InactiveLink(t *testing.T) {
	pub, ph, lh, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "inactivelinkuser", "inactivelink@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "inactivelinkslug")
	linkID := createTestLink(t, lh, userID, profileID)

	// Deactivate the link.
	_, err := db.Exec("UPDATE links SET is_active = 0 WHERE id = ?", linkID)
	if err != nil {
		t.Fatalf("deactivating link: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/link/"+linkID+"/click", nil)
	req.SetPathValue("id", linkID)

	rr := httptest.NewRecorder()
	pub.TrackLinkClick(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("TrackLinkClick for inactive link returned %d, want %d; body: %s",
			rr.Code, http.StatusForbidden, rr.Body.String())
	}
}

func TestGetPublicProfileLinks_EmptyUsername(t *testing.T) {
	pub, _, _, _ := newTestPublicHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles//links", nil)
	req.SetPathValue("username", "")

	rr := httptest.NewRecorder()
	pub.GetPublicProfileLinks(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("GetPublicProfileLinks with empty username returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestGetPublicProfileLinks_PrivateProfile(t *testing.T) {
	pub, ph, _, db := newTestPublicHandlers(t)
	userID := createTestUser(t, db, "linksPrivateUser", "linksprivate@cassocial.invalid")

	body := map[string]interface{}{
		"slug":         "linksprivateslug",
		"display_name": "Private Links Profile",
		"is_public":    false,
	}
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/profiles", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req = withUserID(req, userID)
	rr := httptest.NewRecorder()
	ph.CreateProfile(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("CreateProfile (private) returned %d; body: %s", rr.Code, rr.Body.String())
	}

	pubReq := httptest.NewRequest(http.MethodGet, "/api/v1/profiles/linksprivateslug/links", nil)
	pubReq.SetPathValue("username", "linksprivateslug")
	pubRR := httptest.NewRecorder()
	pub.GetPublicProfileLinks(pubRR, pubReq)

	if pubRR.Code != http.StatusNotFound {
		t.Errorf("GetPublicProfileLinks for private profile returned %d, want %d", pubRR.Code, http.StatusNotFound)
	}
}

// stringer is a dummy type to allow constructing requests with a replaceable body.
type stringer struct{}

func (s *stringer) Read(p []byte) (int, error) { return 0, nil }

// toReadCloser wraps JSON bytes in an io.ReadCloser.
func toReadCloser(data []byte) interface {
	Read([]byte) (int, error)
	Close() error
} {
	return &noopCloser{data: data, pos: 0}
}

type noopCloser struct {
	data []byte
	pos  int
}

func (n *noopCloser) Read(p []byte) (int, error) {
	if n.pos >= len(n.data) {
		return 0, nil
	}
	copied := copy(p, n.data[n.pos:])
	n.pos += copied
	return copied, nil
}

func (n *noopCloser) Close() error { return nil }
