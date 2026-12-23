package handler

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/webappsgo/cassocial/src/config"
)

type adminI2PPageData struct {
	BaseTemplateData
	Config config.I2PConfig
	Status map[string]interface{}
}

func (rt *Router) getI2PConfig(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status": rt.i2pStatus(),
		"config": rt.cfg.Server.I2P,
	})
}

func (rt *Router) validateI2PConfig(w http.ResponseWriter, r *http.Request) {
	var value config.I2PConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&value); err != nil {
		http.Error(w, "Invalid I2P configuration", http.StatusBadRequest)
		return
	}
	if err := value.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "valid"})
}

func (rt *Router) updateI2PConfig(w http.ResponseWriter, r *http.Request) {
	var value config.I2PConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&value); err != nil {
		http.Error(w, "Invalid I2P configuration", http.StatusBadRequest)
		return
	}
	if err := rt.saveI2PConfig(value); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"status": rt.i2pStatus(), "config": value})
}

func (rt *Router) serveAdminI2P(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.i2p.title")
	base.ActiveNav = "i2p"
	renderTemplate(w, "admin_i2p", adminI2PPageData{BaseTemplateData: base, Config: rt.cfg.Server.I2P, Status: rt.i2pStatus()})
}

func (rt *Router) saveAdminI2P(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	value := rt.cfg.Server.I2P
	var err error
	if value.Enabled, err = config.ParseBool(r.FormValue("enabled"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if value.Expose, err = config.ParseBool(r.FormValue("expose"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	value.Binary = r.FormValue("binary")
	value.SAMAddress = r.FormValue("sam_address")
	fields := []struct {
		name string
		to   *int
	}{
		{"virtual_port", &value.VirtualPort}, {"inbound_length", &value.InboundLength},
		{"outbound_length", &value.OutboundLength}, {"inbound_quantity", &value.InboundQuantity},
		{"outbound_quantity", &value.OutboundQuantity}, {"signature_type", &value.SignatureType},
		{"bootstrap_timeout", &value.BootstrapTimeout},
	}
	for _, field := range fields {
		parsed, err := strconv.Atoi(r.FormValue(field.name))
		if err != nil {
			http.Error(w, "Invalid value for "+field.name, http.StatusBadRequest)
			return
		}
		*field.to = parsed
	}
	if err := rt.saveI2PConfig(value); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/i2p", http.StatusSeeOther)
}

func (rt *Router) saveI2PConfig(value config.I2PConfig) error {
	if err := value.Validate(); err != nil {
		return err
	}
	previous := rt.cfg.Server.I2P
	rt.cfg.Server.I2P = value
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.I2P = previous
		return err
	}
	if rt.i2pManager != nil {
		if err := rt.i2pManager.UpdateConfig(value); err != nil {
			rt.cfg.Server.I2P = previous
			_ = rt.cfg.Save()
			return err
		}
	}
	return nil
}

func (rt *Router) regenerateI2PAddress(w http.ResponseWriter, r *http.Request) {
	if rt.i2pManager == nil || !rt.cfg.Server.I2P.Enabled {
		http.Error(w, "I2P is not enabled", http.StatusConflict)
		return
	}
	if err := rt.i2pManager.RegenerateAddress(); err != nil {
		http.Error(w, "Could not regenerate I2P destination", http.StatusInternalServerError)
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]string{"status": "starting"})
}

func (rt *Router) regenerateAdminI2PAddress(w http.ResponseWriter, r *http.Request) {
	if rt.i2pManager == nil || !rt.cfg.Server.I2P.Enabled {
		http.Error(w, "I2P is not enabled", http.StatusConflict)
		return
	}
	if err := rt.i2pManager.RegenerateAddress(); err != nil {
		http.Error(w, "Could not regenerate I2P destination", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/i2p", http.StatusSeeOther)
}

func (rt *Router) restartI2P(w http.ResponseWriter, r *http.Request) {
	if rt.i2pManager == nil {
		http.Error(w, "I2P service is unavailable", http.StatusServiceUnavailable)
		return
	}
	rt.i2pManager.Restart()
	respondJSON(w, http.StatusAccepted, map[string]string{"status": "starting"})
}

func (rt *Router) restartAdminI2P(w http.ResponseWriter, r *http.Request) {
	if rt.i2pManager == nil {
		http.Error(w, "I2P service is unavailable", http.StatusServiceUnavailable)
		return
	}
	rt.i2pManager.Restart()
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/i2p", http.StatusSeeOther)
}

func (rt *Router) i2pStatus() map[string]interface{} {
	if rt.i2pManager == nil {
		return map[string]interface{}{"enabled": false, "provider": "none", "state": "disabled", "eepsite_address": "", "uptime_seconds": 0}
	}
	return rt.i2pManager.Status()
}
