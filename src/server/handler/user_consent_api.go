package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

const userConsentRequestLimit = 16 * 1024

type userConsentUpdateRequest struct {
	Consents map[string]json.RawMessage `json:"consents"`
}

type userCookieConsentImportRequest struct {
	CookieConsent string `json:"cookie_consent"`
}

type importedCookieConsent struct {
	Essential   *bool  `json:"essential"`
	Preferences *bool  `json:"preferences"`
	Analytics   *bool  `json:"analytics"`
	Timestamp   *int64 `json:"timestamp"`
}

func (rt *Router) getUserConsentsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	consents, err := rt.db.GetUserConsents(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load consent history")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": consents})
}

// updateUserConsentsAPI returns the authenticated account consent update API.
// The router supplies the policy version from server.privacy.consent.policy.version.
func (rt *Router) updateUserConsentsAPI(policyVersion string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := server.GetUserIDFromContext(r.Context())
		if !ok {
			respondError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		var request userConsentUpdateRequest
		if err := decodeConsentJSON(w, r, &request); err != nil || len(request.Consents) == 0 {
			respondError(w, http.StatusBadRequest, "invalid consent request")
			return
		}
		values := make(map[string]bool, len(request.Consents))
		for category, raw := range request.Consents {
			if category != "preferences" && category != "analytics" {
				respondError(w, http.StatusBadRequest, "invalid consent category")
				return
			}
			var granted bool
			if err := json.Unmarshal(raw, &granted); err != nil || (len(raw) == 0 || (raw[0] != 't' && raw[0] != 'f')) {
				respondError(w, http.StatusBadRequest, "consent values must be booleans")
				return
			}
			values[category] = granted
		}
		if strings.TrimSpace(policyVersion) == "" {
			respondError(w, http.StatusInternalServerError, "consent policy version is unavailable")
			return
		}
		if err := rt.db.AppendUserConsents(r.Context(), userID, policyVersion, "account_update", values, time.Now().UTC()); err != nil {
			respondError(w, http.StatusInternalServerError, "unable to save consent preferences")
			return
		}
		rt.logUserConsentUpdate(userID, policyVersion, "account_update", values)
		w.Header().Set("Cache-Control", "no-store, private")
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"updated": true}})
	}
}

// importUserConsentsAPI returns the authenticated current cookie snapshot import API.
// The router supplies the policy version from server.privacy.consent.policy.version.
func (rt *Router) importUserConsentsAPI(policyVersion string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := server.GetUserIDFromContext(r.Context())
		if !ok {
			respondError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		var request userCookieConsentImportRequest
		if err := decodeConsentJSON(w, r, &request); err != nil || request.CookieConsent == "" {
			respondError(w, http.StatusBadRequest, "invalid consent import")
			return
		}
		decoded, err := url.PathUnescape(request.CookieConsent)
		if err != nil || decoded == request.CookieConsent {
			respondError(w, http.StatusBadRequest, "invalid consent import encoding")
			return
		}
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(decoded)) != nil || compact.String() != decoded {
			respondError(w, http.StatusBadRequest, "invalid consent import")
			return
		}
		var imported importedCookieConsent
		if err := decodeStrictConsentJSON([]byte(decoded), &imported); err != nil || imported.Essential == nil || imported.Preferences == nil || imported.Analytics == nil || imported.Timestamp == nil || !*imported.Essential || *imported.Timestamp <= 0 {
			respondError(w, http.StatusBadRequest, "invalid consent import")
			return
		}
		if strings.TrimSpace(policyVersion) == "" {
			respondError(w, http.StatusInternalServerError, "consent policy version is unavailable")
			return
		}
		values := map[string]bool{"essential": *imported.Essential, "preferences": *imported.Preferences, "analytics": *imported.Analytics}
		if err := rt.db.AppendUserConsents(r.Context(), userID, policyVersion, "user_import", values, time.Now().UTC()); err != nil {
			respondError(w, http.StatusInternalServerError, "unable to import consent preferences")
			return
		}
		rt.logUserConsentUpdate(userID, policyVersion, "user_import", values)
		w.Header().Set("Cache-Control", "no-store, private")
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"imported": true}})
	}
}

func (rt *Router) logUserConsentUpdate(userID, policyVersion, source string, values map[string]bool) {
	auditSource := "api"
	if source == "web_consent" {
		auditSource = "web"
	}
	rt.logUserConsentUpdateFrom(userID, policyVersion, source, auditSource, values)
}

func (rt *Router) logUserConsentUpdateFrom(userID, policyVersion, source, auditSource string, values map[string]bool) {
	if rt.logger == nil {
		return
	}
	categories := make([]string, 0, len(values))
	for category := range values {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	changes := make(map[string]bool, len(values))
	for category, granted := range values {
		changes[category] = granted
	}
	rt.logger.LogAuditSource(userID, "compliance.consent_updated", "user_consent", auditSource, map[string]interface{}{"consents": changes, "categories": categories, "policy_version": policyVersion, "source": source})
}

func (rt *Router) logWebConsentUpdate(r *http.Request, values map[string]bool) {
	policyVersion := rt.cfg.Server.Privacy.Consent.Policy.Version
	if userID, ok := server.GetUserIDFromContext(r.Context()); ok {
		if err := rt.db.AppendUserConsents(r.Context(), userID, policyVersion, "web_consent", values, time.Now().UTC()); err != nil {
			if rt.logger != nil {
				rt.logger.LogError("consent", "failed to append signed-in web consent history", err)
			}
		}
		rt.logUserConsentUpdate(userID, policyVersion, "web_consent", values)
		return
	}
	if rt.logger == nil {
		return
	}
	changes := make(map[string]bool, len(values))
	for category, granted := range values {
		changes[category] = granted
	}
	rt.logger.LogAuditSource("", "compliance.consent_updated", "user_consent", "web", map[string]interface{}{"consents": changes, "policy_version": policyVersion, "source": "web_consent", "actor_type": "anonymous"})
}

func decodeConsentJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, userConsentRequestLimit)
	return decodeStrictConsentJSONFromReader(r.Body, target)
}

func decodeStrictConsentJSON(data []byte, target any) error {
	return decodeStrictConsentJSONFromReader(bytes.NewReader(data), target)
}

func decodeStrictConsentJSONFromReader(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}
