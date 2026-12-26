package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userPasskeyPrincipal struct {
	ID          string
	AccountID   string
	Username    string
	DisplayName string
	Credentials []webauthn.Credential
}

func (u userPasskeyPrincipal) WebAuthnID() []byte          { return []byte(u.ID) }
func (u userPasskeyPrincipal) WebAuthnName() string        { return u.Username }
func (u userPasskeyPrincipal) WebAuthnDisplayName() string { return u.DisplayName }
func (u userPasskeyPrincipal) WebAuthnCredentials() []webauthn.Credential {
	return u.Credentials
}

func (rt *Router) userPasskeyPrincipal(userID, rpID string) (userPasskeyPrincipal, error) {
	user, err := rt.db.GetUserByID(userID)
	if err != nil {
		return userPasskeyPrincipal{}, err
	}
	if startupRPID := rt.startupPasskeyRPID(); startupRPID != "" && rpID == startupRPID {
		if err := rt.db.BindLegacyPasskeysToRP("user", userID, startupRPID); err != nil {
			return userPasskeyPrincipal{}, err
		}
	}
	credentials, err := rt.db.GetPasskeyCredentialsForRP("user", userID, rpID)
	if err != nil {
		return userPasskeyPrincipal{}, err
	}
	displayName := user.Username
	if settings, settingsErr := rt.db.GetUserSettings(userID); settingsErr == nil && settings.Account.DisplayName != "" {
		displayName = settings.Account.DisplayName
	}
	handle, err := rt.db.GetOrCreateWebAuthnUserHandle("user", user.ID, rpID)
	if err != nil {
		return userPasskeyPrincipal{}, err
	}
	principal := userPasskeyPrincipal{ID: handle, AccountID: user.ID, Username: user.Username, DisplayName: displayName}
	for _, row := range credentials {
		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(row.CredentialJSON), &credential); err != nil {
			return userPasskeyPrincipal{}, fmt.Errorf("decode stored passkey credential: %w", err)
		}
		principal.Credentials = append(principal.Credentials, credential)
	}
	return principal, nil
}

func (rt *Router) startupPasskeyRPID() string {
	return startupPasskeyRPIDForConfig(rt.cfg)
}

func startupPasskeyRPIDForConfig(cfg *config.Config) string {
	startupURL, _ := config.BuildStartupURL(cfg, "")
	parsed, err := url.Parse(startupURL)
	if err != nil || net.ParseIP(parsed.Hostname()) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
}

func bindLegacyPasskeysToStartupRP(db *store.DB, rpID string) {
	count, err := db.CountUnscopedPasskeys()
	if err != nil {
		log.Printf("ERROR: unable to count legacy passkeys without an RP ID: %v", err)
		return
	}
	if count == 0 {
		return
	}
	if rpID == "" || net.ParseIP(rpID) != nil {
		log.Printf("WARN: legacy passkey RP migration skipped because no safe startup RP ID is available")
		return
	}
	if _, err := db.BindUnscopedPasskeysToRP(rpID); err != nil {
		log.Printf("ERROR: unable to bind legacy passkeys to startup RP ID %s: %v", rpID, err)
		return
	}
	log.Printf("Migrated legacy passkeys to startup RP ID %s", rpID)
}

func (rt *Router) userPasskeyRelyingParty(r *http.Request, expectedOrigin string) (*webauthn.WebAuthn, string, error) {
	origin := expectedOrigin
	if origin == "" {
		origins := rt.publicRequestOrigins(r)
		if len(origins) == 0 {
			return nil, "", fmt.Errorf("no trusted request origin")
		}
		origin = origins[0]
	}
	parsed, err := url.Parse(origin)
	validOrigin := false
	if err == nil && parsed.Hostname() != "" {
		switch parsed.Scheme {
		case "https":
			validOrigin = true
		case "http":
			host := parsed.Hostname()
			validOrigin = host == "localhost" || host == "127.0.0.1" || host == "::1"
		}
	}
	if !validOrigin {
		return nil, "", fmt.Errorf("WebAuthn requires a trusted HTTPS origin")
	}
	name := strings.TrimSpace(rt.cfg.Cassocial.SiteName)
	if name == "" {
		name = "Cassocial"
	}
	instance, err := webauthn.New(&webauthn.Config{RPID: parsed.Hostname(), RPDisplayName: name, RPOrigins: []string{origin}})
	if err != nil {
		return nil, "", err
	}
	return instance, origin, nil
}

func randomPasskeySecret() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func passkeySecretHash(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(digest[:])
}

func passkeyRecoveryKeys() ([]string, []string, string, error) {
	keys := make([]string, 10)
	hashes := make([]string, 10)
	var digestBytes []byte
	for index := range keys {
		var raw [6]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, "", err
		}
		keys[index] = hex.EncodeToString(raw[:4]) + "-" + hex.EncodeToString(raw[4:])
		digest := sha256.Sum256([]byte(strings.ToLower(keys[index])))
		hashes[index] = hex.EncodeToString(digest[:])
		digestBytes = append(digestBytes, hashes[index]...)
		digestBytes = append(digestBytes, '\n')
	}
	digest := sha256.Sum256(digestBytes)
	return keys, hashes, hex.EncodeToString(digest[:]), nil
}

func validatePasskeyName(value string) (string, error) {
	name := strings.TrimSpace(value)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 64 {
		return "", fmt.Errorf("passkey name must be 1 to 64 characters")
	}
	for _, character := range name {
		if unicode.IsControl(character) {
			return "", fmt.Errorf("passkey name cannot contain control characters")
		}
	}
	return name, nil
}

type userPasskeyStartRequest struct {
	Password        string `json:"password"`
	CurrentPassword string `json:"current_password"`
}

func (rt *Router) startUserPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var request userPasskeyStartRequest
	if err := decodeRequest(r, &request); err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "invalid registration request")
		return
	}
	password := request.Password
	if password == "" {
		password = request.CurrentPassword
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || !server.VerifyPassword(password, user.PasswordHash) {
		rt.userPasskeyCeremonyError(w, r, http.StatusUnauthorized, "current password is invalid")
		return
	}
	if err := rt.db.DeleteExpiredPasskeyState(time.Now().UTC()); err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to clear expired passkey ceremonies")
		return
	}
	if err := rt.db.ClearPendingMFAEnrollment("user", userID); err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to replace pending enrollment")
		return
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, "")
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "request origin is not valid for passkey registration")
		return
	}
	principal, err := rt.userPasskeyPrincipal(userID, instance.Config.RPID)
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to load passkey account")
		return
	}
	residentKey := true
	options, session, err := instance.BeginRegistration(principal,
		webauthn.WithRegistrationOrigin(origin),
		webauthn.WithAuthenticatorSelection(webauthn.SelectAuthenticator("", &residentKey, string(protocol.VerificationRequired))),
	)
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to start passkey registration")
		return
	}
	now := time.Now().UTC()
	session.Expires = now.Add(5 * time.Minute)
	encodedSession, err := json.Marshal(session)
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to save passkey challenge")
		return
	}
	challengeID, err := randomPasskeySecret()
	if err != nil || rt.db.SavePasskeyChallenge(passkeySecretHash(challengeID), "user", userID, "registration", string(encodedSession), session.Expires) != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to save passkey challenge")
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": challengeID, "public_key": options}})
		return
	}
	passkeys, _ := rt.db.ListUserPasskeys(userID)
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	base.ExtraScripts = append(base.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	page := userPasskeysPageData{BaseTemplateData: base, Passkeys: passkeys, RegistrationJSON: string(mustJSON(options)), ChallengeID: challengeID, PasskeyName: r.FormValue("name")}
	renderTemplate(w, "user_passkeys", page)
}

func (rt *Router) completeUserPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var challengeID, name string
	var credentialJSON []byte
	if isJSONRequest(r) {
		var request struct {
			ChallengeID string          `json:"challenge_id"`
			Credential  json.RawMessage `json:"credential"`
			Name        string          `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "invalid passkey response")
			return
		}
		challengeID, name, credentialJSON = request.ChallengeID, request.Name, request.Credential
	} else {
		if err := r.ParseForm(); err != nil {
			rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "invalid passkey response")
			return
		}
		challengeID, name = r.FormValue("challenge_id"), r.FormValue("name")
		credentialJSON = []byte(r.FormValue("credential"))
	}
	if challengeID == "" || len(credentialJSON) == 0 || len(credentialJSON) > 1<<20 {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "passkey response is incomplete")
		return
	}
	name, err := validatePasskeyName(name)
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	challenge, err := rt.db.ConsumePasskeyChallenge(passkeySecretHash(challengeID), "user", userID, "registration", time.Now().UTC())
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "passkey challenge is invalid or expired")
		return
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil || session.Expires.Before(time.Now()) {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "passkey challenge is invalid or expired")
		return
	}
	instance, expectedOrigin, err := rt.userPasskeyRelyingParty(r, session.Origin)
	originURL, originErr := url.Parse(expectedOrigin)
	if err != nil || originErr != nil || session.RelyingPartyID == "" || originURL.Hostname() != session.RelyingPartyID {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "passkey relying party is invalid")
		return
	}
	principal, err := rt.userPasskeyPrincipal(userID, session.RelyingPartyID)
	if err != nil || string(session.UserID) != principal.ID {
		rt.userPasskeyCeremonyError(w, r, http.StatusBadRequest, "passkey challenge is invalid or expired")
		return
	}
	ceremonyRequest := r.Clone(r.Context())
	ceremonyRequest.Body = io.NopCloser(bytes.NewReader(credentialJSON))
	ceremonyRequest.Header.Set("Content-Type", "application/json")
	credential, err := instance.FinishRegistration(principal, session, ceremonyRequest)
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusUnprocessableEntity, "passkey registration could not be verified")
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	credentialData, err := json.Marshal(credential)
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to save passkey credential")
		return
	}
	keys, hashes, digest, err := passkeyRecoveryKeys()
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to generate recovery keys")
		return
	}
	acknowledgementID, err := randomPasskeySecret()
	if err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusInternalServerError, "unable to prepare recovery-key acknowledgement")
		return
	}
	transportJSON, _ := json.Marshal(credential.Transport)
	passkey := store.PasskeyCredential{
		ID: generateUUID(), CredentialID: credentialID, UserID: userID, RPID: session.RelyingPartyID, Name: name,
		PublicKey: base64.StdEncoding.EncodeToString(credential.PublicKey), SignCount: credential.Authenticator.SignCount,
		Transports: string(transportJSON), AAGUID: hex.EncodeToString(credential.Authenticator.AAGUID),
		CredentialJSON: string(credentialData), CreatedAt: time.Now().UTC(),
	}
	if err := rt.db.CreatePendingUserPasskey(passkey, passkeySecretHash(acknowledgementID), hashes, digest, time.Now().UTC().Add(15*time.Minute)); err != nil {
		rt.userPasskeyCeremonyError(w, r, http.StatusConflict, "passkey could not be saved; it may already be registered")
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"passkey_id": passkey.ID, "recovery_keys": keys, "acknowledgement_id": acknowledgementID, "status": "pending_ack"}})
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	base.ExtraScripts = append(base.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	passkeys, _ := rt.db.ListUserPasskeys(userID)
	renderTemplate(w, "user_passkeys", userPasskeysPageData{BaseTemplateData: base, Passkeys: passkeys, RecoveryKeys: keys, AcknowledgementID: acknowledgementID})
}

func (rt *Router) beginUserPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if err := rt.db.DeleteExpiredPasskeyState(time.Now().UTC()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to clear expired passkey ceremonies")
		return
	}
	var request struct {
		UserID json.RawMessage `json:"user_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeRequest(r, &request); err != nil {
			respondError(w, http.StatusBadRequest, "invalid passkey login request")
			return
		}
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, "")
	if err != nil {
		respondError(w, http.StatusBadRequest, "request origin is not valid for passkey login")
		return
	}
	var options *protocol.CredentialAssertion
	var session *webauthn.SessionData
	userID := ""
	if len(request.UserID) > 0 {
		userID, err = decodeAccountIDJSON(rt.db, "user", request.UserID)
		if err != nil {
			respondError(w, http.StatusUnauthorized, "invalid passkey login request")
			return
		}
	}
	kind := "login"
	if userID != "" {
		account, accountErr := rt.userPasskeyPrincipal(userID, instance.Config.RPID)
		if accountErr != nil || len(account.Credentials) == 0 {
			respondError(w, http.StatusUnauthorized, "invalid passkey login request")
			return
		}
		options, session, err = instance.BeginLogin(account, webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
		kind = "login_mfa"
	} else {
		options, session, err = instance.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to start passkey login")
		return
	}
	now := time.Now().UTC()
	session.Expires = now.Add(5 * time.Minute)
	encodedSession, err := json.Marshal(session)
	challengeID, randomErr := randomPasskeySecret()
	if err != nil || randomErr != nil || rt.db.SavePasskeyChallenge(passkeySecretHash(challengeID), "user", userID, kind, string(encodedSession), session.Expires) != nil {
		respondError(w, http.StatusInternalServerError, "unable to save passkey challenge")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": challengeID, "public_key": options}})
}

func passkeyRequestBinding(r *http.Request) (string, error) {
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return passkeySecretHash(strings.TrimSpace(authorization[len("Bearer "):])), nil
	}
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return "", fmt.Errorf("authenticated user session binding is unavailable")
	}
	return passkeySecretHash("session:" + cookie.Value), nil
}

func (rt *Router) beginUserPasskeyReauthentication(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if err := rt.db.DeleteExpiredPasskeyState(time.Now().UTC()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to clear expired passkey ceremonies")
		return
	}
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	binding, err := passkeyRequestBinding(r)
	if err != nil {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, "")
	if err != nil {
		respondError(w, http.StatusBadRequest, "request origin is not valid for passkey reauthentication")
		return
	}
	principal, err := rt.userPasskeyPrincipal(userID, instance.Config.RPID)
	if err != nil || len(principal.Credentials) == 0 {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	options, session, err := instance.BeginLogin(principal, webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to start passkey reauthentication")
		return
	}
	now := time.Now().UTC()
	session.Expires = now.Add(5 * time.Minute)
	encodedSession, err := json.Marshal(session)
	challengeID, randomErr := randomPasskeySecret()
	if err != nil || randomErr != nil || rt.db.SaveBoundPasskeyChallenge(passkeySecretHash(challengeID), userID, "reauth", string(encodedSession), binding, session.Expires) != nil {
		respondError(w, http.StatusInternalServerError, "unable to save passkey challenge")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": challengeID, "public_key": options}})
}

func (rt *Router) verifyUserReauthentication(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	binding, err := passkeyRequestBinding(r)
	if err != nil {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	var request struct {
		Password     string `json:"password"`
		SecondFactor *struct {
			Type        string          `json:"type"`
			Proof       json.RawMessage `json:"proof"`
			ChallengeID json.RawMessage `json:"challenge_id"`
		} `json:"second_factor"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil || request.Password == "" {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	account, err := rt.db.GetUserByID(userID)
	if err != nil || !server.VerifyPassword(request.Password, account.PasswordHash) {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	passkeys, err := rt.db.GetUserPasskeyCredentials(userID)
	if err != nil {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	mfaRequired := account.TwoFactorEnabled || len(passkeys) > 0
	if country, unusual := rt.unusualAccessCountry(r, userID); unusual {
		mfaRequired = true
		rt.recordUnusualAccess(r, userID, country)
	}
	if mfaRequired && request.SecondFactor == nil {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	if request.SecondFactor != nil {
		factor := request.SecondFactor
		if len(factor.Proof) == 0 || len(factor.Proof) > 1<<20 {
			respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
			return
		}
		switch factor.Type {
		case "passkey":
			var challengeID string
			if len(factor.ChallengeID) == 0 || json.Unmarshal(factor.ChallengeID, &challengeID) != nil || challengeID == "" {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			challenge, consumeErr := rt.db.ConsumeBoundPasskeyChallenge(passkeySecretHash(challengeID), userID, "reauth", binding, time.Now().UTC())
			if consumeErr != nil {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			var session webauthn.SessionData
			if json.Unmarshal([]byte(challenge.SessionData), &session) != nil || session.UserID == nil || session.Expires.Before(time.Now()) {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			instance, origin, rpErr := rt.userPasskeyRelyingParty(r, session.Origin)
			originURL, originErr := url.Parse(origin)
			if rpErr != nil || originErr != nil || session.RelyingPartyID == "" || originURL.Hostname() != session.RelyingPartyID {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			principal, principalErr := rt.userPasskeyPrincipal(userID, session.RelyingPartyID)
			if principalErr != nil || string(session.UserID) != principal.ID {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			assertion := r.Clone(r.Context())
			assertion.Body = io.NopCloser(bytes.NewReader(factor.Proof))
			assertion.Header.Set("Content-Type", "application/json")
			credential, verifyErr := instance.FinishLogin(principal, session, assertion)
			if verifyErr != nil {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			credentialJSON, marshalErr := json.Marshal(credential)
			if marshalErr != nil || updateUserPasskeyCredentialByCredential(rt.db, principal, credential, string(credentialJSON), time.Now().UTC()) != nil {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
		case "totp", "recovery_key":
			if len(factor.ChallengeID) != 0 || rt.authHandlers == nil || rt.authHandlers.auth == nil || factor.Type == "totp" && !account.TwoFactorEnabled || factor.Type == "recovery_key" && !mfaRequired {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			var proof string
			if json.Unmarshal(factor.Proof, &proof) != nil || proof == "" || len(proof) > 512 {
				respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
				return
			}
			if factor.Type == "totp" {
				user, userErr := rt.authHandlers.auth.GetUserByID(userID)
				valid := false
				if userErr == nil {
					valid, userErr = rt.authHandlers.auth.Verify2FACode(user, proof)
				}
				if userErr != nil || !valid {
					respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
					return
				}
			} else {
				consumed, consumeErr := rt.db.ConsumeUserBackupCode(userID, passkeySecretHash(proof), time.Now().UTC())
				if consumeErr != nil || !consumed {
					respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
					return
				}
			}
		default:
			respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
			return
		}
	}
	proofID, err := randomPasskeySecret()
	expiresAt := time.Now().UTC().Add(15 * time.Minute)
	if err != nil || rt.db.SaveUserReauthenticationProof(proofID, userID, binding, expiresAt) != nil {
		respondError(w, http.StatusInternalServerError, "unable to store reauthentication proof")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verified": true, "expires_at": expiresAt.Format(time.RFC3339)}})
}

func updateUserPasskeyCredentialByCredential(db *store.DB, principal userPasskeyPrincipal, credential *webauthn.Credential, encoded string, now time.Time) error {
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	passkey, err := db.GetUserPasskeyByCredentialID(credentialID)
	if err != nil || passkey.UserID != principal.AccountID {
		return fmt.Errorf("passkey credential no longer exists")
	}
	return db.UpdateUserPasskeyCredential(passkey.ID, encoded, credential.Authenticator.SignCount, now)
}

func (rt *Router) finishUserPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	var request struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	if err := decodeRequest(r, &request); err != nil || request.ChallengeID == "" || len(request.Credential) == 0 || len(request.Credential) > 1<<20 {
		respondError(w, http.StatusBadRequest, "invalid passkey response")
		return
	}
	credentialPayload := bytes.TrimSpace(request.Credential)
	if len(credentialPayload) == 0 {
		respondError(w, http.StatusBadRequest, "invalid passkey response")
		return
	}
	if credentialPayload[0] == '"' {
		var legacyCredential string
		if json.Unmarshal(credentialPayload, &legacyCredential) != nil || legacyCredential == "" {
			respondError(w, http.StatusBadRequest, "invalid passkey response")
			return
		}
		credentialPayload = []byte(legacyCredential)
	} else if credentialPayload[0] != '{' {
		respondError(w, http.StatusBadRequest, "invalid passkey response")
		return
	}
	challenge, err := rt.db.ConsumeUserPasskeyLoginChallenge(passkeySecretHash(request.ChallengeID), time.Now().UTC())
	if err != nil {
		respondError(w, http.StatusUnauthorized, "invalid passkey challenge")
		return
	}
	var session webauthn.SessionData
	if json.Unmarshal([]byte(challenge.SessionData), &session) != nil || session.Expires.Before(time.Now()) {
		respondError(w, http.StatusUnauthorized, "invalid passkey challenge")
		return
	}
	instance, expectedOrigin, err := rt.userPasskeyRelyingParty(r, session.Origin)
	originURL, originErr := url.Parse(expectedOrigin)
	if err != nil || originErr != nil || session.RelyingPartyID == "" || originURL.Hostname() != session.RelyingPartyID {
		respondError(w, http.StatusUnauthorized, "invalid passkey challenge")
		return
	}
	ceremonyRequest := r.Clone(r.Context())
	ceremonyRequest.Body = io.NopCloser(bytes.NewReader(credentialPayload))
	ceremonyRequest.Header.Set("Content-Type", "application/json")
	var passkeyID string
	var accountID string
	var credential *webauthn.Credential
	passkeyOwnerType := challenge.UserType
	accountID = challenge.UserID
	if challenge.UserID != "" {
		if challenge.UserType != "user" {
			respondError(w, http.StatusUnauthorized, "invalid passkey challenge")
			return
		}
		known, principalErr := rt.userPasskeyPrincipal(challenge.UserID, session.RelyingPartyID)
		if principalErr != nil || string(session.UserID) != known.ID {
			respondError(w, http.StatusUnauthorized, "invalid passkey challenge")
			return
		}
		credential, err = instance.FinishLogin(known, session, ceremonyRequest)
		if err == nil {
			stored, getErr := rt.db.GetUserPasskeyByCredentialID(base64.RawURLEncoding.EncodeToString(credential.ID))
			if getErr != nil || stored.UserID != challenge.UserID {
				err = fmt.Errorf("passkey credential not found")
			} else {
				passkeyID = stored.ID
			}
		}
	} else {
		_, credential, err = instance.FinishPasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
			stored, getErr := rt.db.GetPasskeyByCredentialID(base64.RawURLEncoding.EncodeToString(rawID))
			if getErr != nil {
				return nil, fmt.Errorf("passkey credential not found")
			}
			passkeyID = stored.ID
			passkeyOwnerType = stored.UserType
			accountID = stored.UserID
			account, accountErr := rt.passkeyPrincipalForLogin(stored.UserType, stored.UserID, session.RelyingPartyID)
			if accountErr == nil && string(userHandle) != account.ID {
				return nil, fmt.Errorf("passkey user handle does not match the account")
			}
			return account, accountErr
		}, session, ceremonyRequest)
	}
	if err != nil {
		respondError(w, http.StatusUnauthorized, "invalid passkey assertion")
		return
	}
	credentialJSON, err := json.Marshal(credential)
	if err != nil || passkeyID == "" || rt.db.UpdatePasskeyCredential(passkeyID, passkeyOwnerType, string(credentialJSON), credential.Authenticator.SignCount, time.Now().UTC()) != nil {
		respondError(w, http.StatusInternalServerError, "unable to update passkey")
		return
	}
	user, isAdmin, err := rt.authHandlers.auth.GetPartialSessionAccount(passkeyOwnerType, accountID)
	if err != nil || passkeyOwnerType == "user" && rt.cfg.Server.Users.Registration.RequireEmailVerification && !user.EmailVerified {
		respondError(w, http.StatusUnauthorized, "invalid passkey assertion")
		return
	}
	if err := rt.authHandlers.auth.ResetAccountLoginLockout(user, isAdmin); err != nil {
		respondError(w, http.StatusServiceUnavailable, "account security status is unavailable")
		return
	}
	if !isPasskeyAPIRequest(r) {
		session, sessionErr := rt.authHandlers.createBrowserSessionWithAuthMethod(r, user.ID, user.Username, user.Role, isAdmin, "passkey")
		if sessionErr != nil {
			respondError(w, http.StatusInternalServerError, "unable to start browser session")
			return
		}
		rt.authHandlers.setSessionCookie(w, r, session.CookieToken, isAdmin)
		rt.authHandlers.auth.CompletePasswordLogin(user, isAdmin)
		destination := rt.authHandlers.userBase() + "/"
		if isAdmin {
			destination = rt.authHandlers.adminBase + "/"
		}
		respondJSON(w, http.StatusOK, map[string]string{"redirect": destination})
		return
	}
	token, err := rt.authHandlers.issueLoginAPIToken(user, isAdmin)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to start user session")
		return
	}
	rt.authHandlers.auth.CompletePasswordLogin(user, isAdmin)
	accountKind := "user"
	if isAdmin {
		accountKind = "admin"
	}
	responseUser, err := accountUserJSON(rt.db, accountKind, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token, "user": responseUser}})
}

func isPasskeyAPIRequest(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/")
}

func (rt *Router) passkeyPrincipalForLogin(userType, userID, rpID string) (userPasskeyPrincipal, error) {
	if userType == "user" {
		return rt.userPasskeyPrincipal(userID, rpID)
	}
	if userType != "admin" {
		return userPasskeyPrincipal{}, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	admin, err := rt.db.GetServerAdminByID(userID)
	if err != nil {
		return userPasskeyPrincipal{}, err
	}
	if _, isAdmin, err := rt.authHandlers.auth.GetPartialSessionAccount("admin", userID); err != nil || !isAdmin {
		return userPasskeyPrincipal{}, fmt.Errorf("server admin passkey owner is unavailable")
	}
	if startupRPID := rt.startupPasskeyRPID(); startupRPID != "" && rpID == startupRPID {
		if err := rt.db.BindLegacyPasskeysToRP("admin", userID, startupRPID); err != nil {
			return userPasskeyPrincipal{}, err
		}
	}
	rows, err := rt.db.GetPasskeyCredentialsForRP("admin", userID, rpID)
	if err != nil {
		return userPasskeyPrincipal{}, err
	}
	handle, err := rt.db.GetOrCreateWebAuthnUserHandle("admin", admin.ID, rpID)
	if err != nil {
		return userPasskeyPrincipal{}, err
	}
	principal := userPasskeyPrincipal{ID: handle, AccountID: admin.ID, Username: admin.Username, DisplayName: admin.Username}
	for _, row := range rows {
		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(row.CredentialJSON), &credential); err != nil {
			return userPasskeyPrincipal{}, fmt.Errorf("decode stored admin passkey credential: %w", err)
		}
		principal.Credentials = append(principal.Credentials, credential)
	}
	return principal, nil
}

func (rt *Router) userPasskeyCeremonyError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if isJSONRequest(r) {
		respondError(w, status, message)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	base.FlashError = message
	passkeys, err := rt.db.ListUserPasskeys(func() string { value, _ := server.GetUserIDFromContext(r.Context()); return value }())
	if err == nil {
		renderTemplateStatus(w, "user_passkeys", userPasskeysPageData{BaseTemplateData: base, Passkeys: passkeys}, status)
		return
	}
	http.Error(w, message, status)
}

func mustJSON(value any) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}
