package handler

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	customdomainservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

type customDomainAdminAPI struct {
	db  *store.DB
	ssl *customdomainservice.CustomDomainSSLService
}

type customDomainAdminItem struct {
	customDomainResponse
	OwnerType string `json:"owner_type"`
	OwnerID   any    `json:"owner_id"`
}

type customDomainAdminListData struct {
	Domains []customDomainAdminItem `json:"domains"`
	Limit   int                     `json:"limit"`
	Offset  int                     `json:"offset"`
}

type customDomainAdminStatusRequest struct {
	Reason string `json:"reason,omitempty"`
}

func (api *customDomainAdminAPI) List(w http.ResponseWriter, r *http.Request) {
	limit, offset := 100, 0
	var err error
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
	}
	if err == nil {
		if raw := r.URL.Query().Get("offset"); raw != "" {
			offset, err = strconv.Atoi(raw)
		}
	}
	if err != nil || limit < 1 || limit > 500 || offset < 0 {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "limit must be 1–500 and offset must be non-negative")
		return
	}
	domains, err := api.db.ListCustomDomains(limit, offset)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load custom domains")
		return
	}
	result := make([]customDomainAdminItem, 0, len(domains))
	for i := range domains {
		result = append(result, api.item(&domains[i]))
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": customDomainAdminListData{Domains: result, Limit: limit, Offset: offset}})
}

func (api *customDomainAdminAPI) Get(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.domain(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": api.item(domain)})
}

func (api *customDomainAdminAPI) Delete(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.domain(w, r)
	if !ok {
		return
	}
	actorID, ok := adminDomainActorID(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "administrator identity is unavailable")
		return
	}
	if err := api.db.DeleteCustomDomain(r.Context(), domain.ID, "admin", actorID, time.Now().UTC()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to delete custom domain")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": customDomainDeleteData{Deleted: true, Domain: domainNameForPage(domain)}})
}

func (api *customDomainAdminAPI) Suspend(w http.ResponseWriter, r *http.Request) {
	api.setStatus(w, r, "suspended")
}
func (api *customDomainAdminAPI) Unsuspend(w http.ResponseWriter, r *http.Request) {
	api.setStatus(w, r, "active")
}

func (api *customDomainAdminAPI) setStatus(w http.ResponseWriter, r *http.Request, status string) {
	domain, ok := api.domain(w, r)
	if !ok {
		return
	}
	var request customDomainAdminStatusRequest
	if status == "suspended" {
		if err := decodeCustomDomainJSON(r, &request); err != nil || strings.TrimSpace(request.Reason) == "" || len(request.Reason) > 500 {
			respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "a suspension reason of 1–500 characters is required")
			return
		}
	}
	actorID, ok := adminDomainActorID(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "administrator identity is unavailable")
		return
	}
	if err := api.db.SetCustomDomainStatus(r.Context(), domain.ID, status, request.Reason, actorID, time.Now().UTC()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to update custom domain status")
		return
	}
	updated, err := api.db.GetCustomDomainByID(domain.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load updated domain")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": api.item(updated)})
}

func (api *customDomainAdminAPI) RenewSSL(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.domain(w, r)
	if !ok {
		return
	}
	if api.ssl == nil {
		respondError(w, http.StatusServiceUnavailable, "custom-domain SSL is unavailable")
		return
	}
	updated, err := api.ssl.Renew(r.Context(), domain.ID)
	if err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "SSL_CHALLENGE_FAILED", "certificate renewal failed; check the challenge configuration and DNS")
		return
	}
	response := customDomainSSLStatusData{Domain: domainNameForPage(updated), SSLEnabled: updated.SSLEnabled, SSLStatus: updated.SSLStatus}
	if updated.SSLChallenge.Valid {
		value := updated.SSLChallenge.String
		response.SSLChallenge = &value
	}
	if updated.SSLIssuedAt.Valid {
		value := time.Unix(updated.SSLIssuedAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLIssuedAt = &value
	}
	if updated.SSLExpiresAt.Valid {
		value := time.Unix(updated.SSLExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLExpiresAt = &value
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (api *customDomainAdminAPI) domain(w http.ResponseWriter, r *http.Request) (*store.CustomDomain, bool) {
	name := r.PathValue("domain")
	wildcard := strings.HasPrefix(name, "*.")
	if wildcard {
		name = strings.TrimPrefix(name, "*.")
	}
	if name == "" {
		respondError(w, http.StatusNotFound, "custom domain not found")
		return nil, false
	}
	domain, err := api.db.GetCustomDomainByName(name)
	if err != nil || domain.IsWildcard != wildcard {
		respondError(w, http.StatusNotFound, "custom domain not found")
		return nil, false
	}
	return domain, true
}

func (api *customDomainAdminAPI) item(domain *store.CustomDomain) customDomainAdminItem {
	return customDomainAdminItem{customDomainResponse: newCustomDomainAPI(api.db, nil).publicDomain(domain), OwnerType: domain.OwnerType, OwnerID: domain.OwnerID}
}

func adminDomainActorID(ctx context.Context) (string, bool) {
	claims, ok := server.GetClaimsFromContext(ctx)
	if !ok || strings.TrimSpace(claims.UserID) == "" {
		return "", false
	}
	return claims.UserID, true
}
