package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type adminTorPageData struct {
	BaseTemplateData
	Config config.TorConfig
	Status map[string]interface{}
	Vanity server.TorVanityStatus
}

type torSettingsPatch struct {
	Enabled             *bool `json:"enabled"`
	UseNetwork          *bool `json:"use_network"`
	AllowUserPreference *bool `json:"allow_user_preference"`
}

type torSettingsResponse struct {
	Enabled             bool `json:"enabled"`
	UseNetwork          bool `json:"use_network"`
	AllowUserPreference bool `json:"allow_user_preference"`
}

type torVanityRequest struct {
	Prefix  string `json:"prefix"`
	Workers int    `json:"workers"`
}

func torSettings(value config.TorConfig) torSettingsResponse {
	return torSettingsResponse{Enabled: value.Enabled, UseNetwork: value.UseNetwork, AllowUserPreference: value.AllowUserPreference}
}

func (rt *Router) getTorConfig(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, map[string]interface{}{"status": rt.torStatus(), "config": torSettings(rt.torConfig())})
}

func (rt *Router) validateTorConfig(w http.ResponseWriter, r *http.Request) {
	if !rt.torAvailable() {
		respondAPIError(w, http.StatusConflict, "TOR_UNAVAILABLE", "Tor is not installed")
		return
	}
	var value torSettingsPatch
	if err := decodeTorSettings(w, r, &value); err != nil {
		respondError(w, http.StatusBadRequest, "invalid Tor settings")
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "valid"})
}

func (rt *Router) updateTorConfig(w http.ResponseWriter, r *http.Request) {
	if !rt.torAvailable() {
		respondAPIError(w, http.StatusConflict, "TOR_UNAVAILABLE", "Tor is not installed")
		return
	}
	var patch torSettingsPatch
	if err := decodeTorSettings(w, r, &patch); err != nil {
		respondError(w, http.StatusBadRequest, "invalid Tor settings")
		return
	}
	value := rt.torConfig()
	if patch.Enabled != nil {
		value.Enabled = *patch.Enabled
	}
	if patch.UseNetwork != nil {
		value.UseNetwork = *patch.UseNetwork
	}
	if patch.AllowUserPreference != nil {
		value.AllowUserPreference = *patch.AllowUserPreference
	}
	if err := rt.saveTorConfig(value); err != nil {
		respondError(w, http.StatusInternalServerError, "could not save Tor settings")
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"status": rt.torStatus(), "config": torSettings(value)})
}

func decodeTorSettings(w http.ResponseWriter, r *http.Request, target *torSettingsPatch) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	var fields map[string]json.RawMessage
	if err := decoder.Decode(&fields); err != nil {
		return fmt.Errorf("invalid Tor settings: %w", err)
	}
	if fields == nil {
		return fmt.Errorf("invalid Tor settings object")
	}
	for key, raw := range fields {
		var destination **bool
		switch key {
		case "enabled":
			destination = &target.Enabled
		case "use_network":
			destination = &target.UseNetwork
		case "allow_user_preference":
			destination = &target.AllowUserPreference
		default:
			return fmt.Errorf("unknown Tor setting")
		}
		var value bool
		if err := json.Unmarshal(raw, &value); err != nil {
			return fmt.Errorf("invalid Tor setting value")
		}
		*destination = &value
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("invalid Tor settings: multiple JSON values")
		}
		return fmt.Errorf("invalid Tor settings: %w", err)
	}
	return nil
}

func (rt *Router) serveAdminTor(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.tor.title")
	base.ActiveNav = "tor"
	vanity := server.TorVanityStatus{State: "idle", Candidates: []string{}}
	if rt.torService != nil {
		vanity = rt.torService.VanitySearchStatus()
	}
	renderTemplate(w, "admin_tor", adminTorPageData{BaseTemplateData: base, Config: rt.torConfig(), Status: rt.torStatus(), Vanity: vanity})
}

func (rt *Router) saveAdminTor(w http.ResponseWriter, r *http.Request) {
	if !rt.torAvailable() {
		rt.renderHTTPError(w, r, http.StatusConflict)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	value := rt.torConfig()
	var err error
	if value.Enabled, err = config.ParseBool(r.FormValue("enabled"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if value.UseNetwork, err = config.ParseBool(r.FormValue("use_network"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if value.AllowUserPreference, err = config.ParseBool(r.FormValue("allow_user_preference"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if err := rt.saveTorConfig(value); err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) saveTorConfig(value config.TorConfig) error {
	previous := rt.cfg.Tor
	rt.cfg.Tor = value
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Tor = previous
		return err
	}
	rt.SetRuntimeTorConfig(value)
	if rt.torService != nil {
		rt.torService.Configure(value)
	}
	return nil
}

func (rt *Router) restartTor(w http.ResponseWriter, r *http.Request) {
	if !rt.torAvailable() {
		respondAPIError(w, http.StatusConflict, "TOR_UNAVAILABLE", "Tor is not installed")
		return
	}
	if rt.torService == nil {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Tor service is unavailable")
		return
	}
	rt.torService.Restart()
	respondJSON(w, http.StatusAccepted, map[string]string{"status": "starting"})
}

func (rt *Router) restartAdminTor(w http.ResponseWriter, r *http.Request) {
	if !rt.torAvailable() {
		rt.renderHTTPError(w, r, http.StatusConflict)
		return
	}
	if rt.torService == nil {
		http.Error(w, "Tor service is unavailable", http.StatusServiceUnavailable)
		return
	}
	rt.torService.Restart()
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) regenerateTorAddress(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil || !rt.torAvailable() || !rt.torConfig().Enabled {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Enabled Tor service is unavailable")
		return
	}
	var request struct {
		Confirm string `json:"confirm"`
	}
	if !decodeStrictJSON(w, r, &request, 1<<20) {
		return
	}
	if request.Confirm != "REGENERATE" {
		respondAPIError(w, http.StatusBadRequest, "CONFIRMATION_REQUIRED", "Confirm replacement of the current Tor address")
		return
	}
	address, err := rt.torService.RegenerateAddress()
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "TOR_REGENERATION_FAILED", "Tor address regeneration failed")
		return
	}
	rt.auditTorAddressChange(r, "api", "tor.address_regenerated", address)
	respondJSON(w, http.StatusOK, map[string]string{"onion_address": address})
}

func (rt *Router) regenerateAdminTorAddress(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil || !rt.torAvailable() || !rt.torConfig().Enabled {
		rt.renderHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	if r.FormValue("confirm") != "REGENERATE" {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	address, err := rt.torService.RegenerateAddress()
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	rt.auditTorAddressChange(r, "web", "tor.address_regenerated", address)
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) auditTorAddressChange(r *http.Request, source, action, address string) {
	if rt.logger == nil {
		return
	}
	adminID, _ := server.GetUserIDFromContext(r.Context())
	details := map[string]any{"onion_address": address}
	if circuitID, ok := server.TorCircuitID(r.Context()); ok {
		details["circuit_id"] = fmt.Sprintf("tor:%d", circuitID)
	}
	rt.logger.LogAuditSource(adminID, action, "server.network.tor", source, details)
}

func (rt *Router) getTorVanity(w http.ResponseWriter, _ *http.Request) {
	if rt.torService == nil {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Tor service is unavailable")
		return
	}
	respondJSON(w, http.StatusOK, rt.torService.VanitySearchStatus())
}

func (rt *Router) startTorVanity(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Tor service is unavailable")
		return
	}
	var request torVanityRequest
	if !decodeStrictJSON(w, r, &request, 1<<20) {
		return
	}
	if err := rt.torService.StartVanitySearch(request.Prefix, request.Workers); err != nil {
		status := http.StatusUnprocessableEntity
		code := "INVALID_PREFIX"
		if errors.Is(err, server.ErrTorVanityAlreadyRunning) {
			status = http.StatusConflict
			code = "VANITY_SEARCH_RUNNING"
		}
		respondAPIError(w, status, code, err.Error())
		return
	}
	respondJSON(w, http.StatusAccepted, rt.torService.VanitySearchStatus())
}

func (rt *Router) cancelTorVanity(w http.ResponseWriter, _ *http.Request) {
	if rt.torService == nil {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Tor service is unavailable")
		return
	}
	rt.torService.CancelVanitySearch()
	respondJSON(w, http.StatusAccepted, rt.torService.VanitySearchStatus())
}

func (rt *Router) startAdminTorVanity(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil {
		rt.renderHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	workers := 0
	if value := r.FormValue("workers"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			rt.renderHTTPError(w, r, http.StatusUnprocessableEntity)
			return
		}
		workers = parsed
	}
	if err := rt.torService.StartVanitySearch(r.FormValue("prefix"), workers); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, server.ErrTorVanityAlreadyRunning) {
			status = http.StatusConflict
		}
		rt.renderHTTPError(w, r, status)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) cancelAdminTorVanity(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil {
		rt.renderHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	rt.torService.CancelVanitySearch()
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) applyAdminTorVanity(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil || !rt.torConfig().Enabled || r.FormValue("confirm") != "yes" {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if err := rt.torService.ApplyVanityCandidate(r.FormValue("address")); err != nil {
		rt.renderHTTPError(w, r, http.StatusConflict)
		return
	}
	rt.auditTorAddressChange(r, "web", "tor.address_applied", r.FormValue("address"))
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) importAdminTorKeys(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil {
		rt.renderHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	var secret []byte
	filename := ""
	hasUpload := false
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		if part.FormName() == "key" || part.FileName() != "" {
			if hasUpload {
				_ = part.Close()
				rt.renderHTTPError(w, r, http.StatusBadRequest)
				return
			}
			hasUpload = true
			filename = part.FileName()
			secret, err = io.ReadAll(io.LimitReader(part, 1<<20+1))
			_ = part.Close()
			if err != nil || len(secret) > 1<<20 {
				rt.renderHTTPError(w, r, http.StatusRequestEntityTooLarge)
				return
			}
		} else {
			_ = part.Close()
		}
	}
	if !hasUpload {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	address := ""
	if strings.HasSuffix(strings.ToLower(filename), ".zip") {
		address, err = rt.torService.ImportVanityArchive(bytes.NewReader(secret), int64(len(secret)))
	} else {
		address, err = rt.torService.ImportVanitySecret(secret)
	}
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusUnprocessableEntity)
		return
	}
	rt.auditTorAddressChange(r, "web", "tor.keys_imported", address)
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/tor", http.StatusSeeOther)
}

func (rt *Router) applyTorVanity(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil || !rt.torAvailable() {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Tor service is unavailable")
		return
	}
	var request struct {
		Address string `json:"address"`
	}
	if !decodeStrictJSON(w, r, &request, 1<<20) {
		return
	}
	if !rt.torConfig().Enabled {
		respondAPIError(w, http.StatusConflict, "TOR_DISABLED", "Enable the Tor hidden service before applying keys")
		return
	}
	if err := rt.torService.ApplyVanityCandidate(request.Address); err != nil {
		respondAPIError(w, http.StatusConflict, "TOR_KEY_APPLY_FAILED", err.Error())
		return
	}
	rt.auditTorAddressChange(r, "api", "tor.address_applied", request.Address)
	respondJSON(w, http.StatusOK, map[string]string{"onion_address": request.Address})
}

func (rt *Router) importTorKeys(w http.ResponseWriter, r *http.Request) {
	if rt.torService == nil {
		respondAPIError(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", "Tor service is unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaTypeErr != nil {
		respondAPIError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Upload a Tor secret key or a ZIP key archive")
		return
	}
	if strings.EqualFold(mediaType, "application/zip") {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			respondAPIError(w, http.StatusBadRequest, "INVALID_KEY_ARCHIVE", "Invalid Tor key archive")
			return
		}
		address, err := rt.torService.ImportVanityArchive(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_TOR_KEYS", err.Error())
			return
		}
		rt.auditTorAddressChange(r, "api", "tor.keys_imported", address)
		respondJSON(w, http.StatusCreated, map[string]string{"address": address})
		return
	}
	if !strings.EqualFold(mediaType, "multipart/form-data") {
		respondAPIError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Upload a Tor secret key or a ZIP key archive")
		return
	}
	reader, err := r.MultipartReader()
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "INVALID_UPLOAD", "Invalid Tor key upload")
		return
	}
	var secret []byte
	filename := ""
	hasUpload := false
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			respondAPIError(w, http.StatusBadRequest, "INVALID_UPLOAD", "Invalid Tor key upload")
			return
		}
		if part.FormName() != "key" && part.FileName() == "" {
			_ = part.Close()
			continue
		}
		if hasUpload {
			_ = part.Close()
			respondAPIError(w, http.StatusBadRequest, "INVALID_UPLOAD", "Upload one Tor key file or one ZIP archive")
			return
		}
		hasUpload = true
		filename = part.FileName()
		secret, err = io.ReadAll(io.LimitReader(part, 1<<20+1))
		_ = part.Close()
		if err != nil || len(secret) > 1<<20 {
			respondAPIError(w, http.StatusRequestEntityTooLarge, "UPLOAD_TOO_LARGE", "Tor key upload is too large")
			return
		}
	}
	if !hasUpload {
		respondAPIError(w, http.StatusBadRequest, "INVALID_UPLOAD", "Upload one Tor key file or one ZIP archive")
		return
	}
	if strings.HasSuffix(strings.ToLower(filename), ".zip") {
		address, err := rt.torService.ImportVanityArchive(bytes.NewReader(secret), int64(len(secret)))
		if err != nil {
			respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_TOR_KEYS", err.Error())
			return
		}
		respondJSON(w, http.StatusCreated, map[string]string{"address": address})
		return
	}
	var address string
	if strings.HasSuffix(strings.ToLower(filename), ".zip") {
		address, err = rt.torService.ImportVanityArchive(bytes.NewReader(secret), int64(len(secret)))
	} else {
		address, err = rt.torService.ImportVanitySecret(secret)
	}
	if err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_TOR_KEYS", err.Error())
		return
	}
	rt.auditTorAddressChange(r, "api", "tor.keys_imported", address)
	respondJSON(w, http.StatusCreated, map[string]string{"address": address})
}

func (rt *Router) torAvailable() bool {
	status := rt.torStatus()
	available, _ := status["available"].(bool)
	return available
}

func (rt *Router) torStatus() map[string]interface{} {
	if rt.torService == nil {
		return map[string]interface{}{"enabled": false, "running": false, "available": false, "state": "no_provider", "onion_address": ""}
	}
	status := rt.torService.GetStatus()
	status["available"] = rt.torService.BinaryAvailable()
	return status
}
