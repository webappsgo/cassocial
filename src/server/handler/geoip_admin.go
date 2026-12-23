package handler

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	commonformat "github.com/webappsgo/cassocial/src/common/format"
	"github.com/webappsgo/cassocial/src/config"
)

type adminGeoIPPageData struct {
	BaseTemplateData
	DenyCountries  string
	AllowCountries string
	Presets        []string
	DatabaseRows   []adminGeoIPDatabaseRow
}

type adminGeoIPDatabaseRow struct {
	Name        string
	StatusKey   string
	LastUpdated string
	Size        int64
	SizeDisplay string
	HasUpdate   bool
	HasFile     bool
}

func (rt *Router) serveAdminGeoIP(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.geoip.title")
	base.ActiveNav = "geoip"
	stats := rt.geoip.GetStats()
	databaseState, _ := stats["databases"].(map[string]string)
	databaseUpdated, _ := stats["last_updated_by_database"].(map[string]time.Time)
	databaseSizes, _ := stats["database_sizes"].(map[string]int64)
	databaseHealth := rt.geoip.HealthChecks()
	rows := make([]adminGeoIPDatabaseRow, 0, len(databaseState))
	for _, asset := range []string{"asn", "country", "city_ipv4", "city_ipv6"} {
		statusKey := "admin.blocklists.not_loaded"
		switch {
		case databaseState[asset] == "ready" && databaseHealth["geoip_"+asset] == "ok":
			statusKey = "admin.blocklists.active"
		case databaseState[asset] == "ready" || databaseState[asset] == "error":
			statusKey = "admin.blocklists.degraded"
		}
		updated := databaseUpdated[asset]
		size, hasFile := databaseSizes[asset]
		rows = append(rows, adminGeoIPDatabaseRow{
			Name:        geoIPAssetFilename(asset),
			StatusKey:   statusKey,
			LastUpdated: updated.Format(time.RFC3339),
			Size:        size,
			SizeDisplay: commonformat.Size(uint64(max(size, 0)), base.Lang, commonformat.Translate(base.T)),
			HasUpdate:   !updated.IsZero(),
			HasFile:     hasFile,
		})
	}
	presets := make([]string, 0, len(rt.cfg.Server.GeoIP.Presets))
	for name := range rt.cfg.Server.GeoIP.Presets {
		presets = append(presets, name)
	}
	sort.Strings(presets)
	renderTemplate(w, "admin_geoip", adminGeoIPPageData{
		BaseTemplateData: base,
		DenyCountries:    strings.Join(rt.cfg.Server.GeoIP.DenyCountries, ", "),
		AllowCountries:   strings.Join(rt.cfg.Server.GeoIP.AllowCountries, ", "),
		Presets:          presets,
		DatabaseRows:     rows,
	})
}

func geoIPAssetFilename(name string) string {
	switch name {
	case "asn":
		return "origin-asn.mmdb"
	case "country":
		return "user-country.mmdb"
	case "city_ipv4":
		return "dbip-city-ipv4.mmdb"
	case "city_ipv6":
		return "dbip-city-ipv6.mmdb"
	default:
		return name
	}
}

func (rt *Router) saveAdminGeoIP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	geoip := rt.cfg.Server.GeoIP
	geoip.Presets = make(map[string][]string, len(rt.cfg.Server.GeoIP.Presets))
	for name, countries := range rt.cfg.Server.GeoIP.Presets {
		geoip.Presets[name] = append([]string(nil), countries...)
	}
	action := r.FormValue("action")
	switch action {
	case "save", "save_preset", "apply_preset":
	default:
		http.Error(w, "Invalid GeoIP action", http.StatusBadRequest)
		return
	}

	if action == "apply_preset" {
		codes, ok := geoip.Presets[r.FormValue("apply_preset")]
		if !ok {
			http.Error(w, "Unknown GeoIP preset", http.StatusBadRequest)
			return
		}
		switch r.FormValue("preset_scope") {
		case "deny":
			geoip.DenyCountries = append([]string(nil), codes...)
		case "allow":
			geoip.AllowCountries = append([]string(nil), codes...)
		default:
			http.Error(w, "Invalid preset scope", http.StatusBadRequest)
			return
		}
	} else {
		deny, err := parseCountryCodes(r.FormValue("deny_countries"))
		if err != nil {
			http.Error(w, "Invalid deny country list: "+err.Error(), http.StatusBadRequest)
			return
		}
		allow, err := parseCountryCodes(r.FormValue("allow_countries"))
		if err != nil {
			http.Error(w, "Invalid allow country list: "+err.Error(), http.StatusBadRequest)
			return
		}
		geoip.DenyCountries, geoip.AllowCountries = deny, allow
	}

	if action == "save_preset" {
		name := strings.TrimSpace(r.FormValue("preset_name"))
		var codes []string
		switch r.FormValue("preset_scope") {
		case "deny":
			codes = append([]string(nil), geoip.DenyCountries...)
		case "allow":
			codes = append([]string(nil), geoip.AllowCountries...)
		default:
			http.Error(w, "Invalid preset scope", http.StatusBadRequest)
			return
		}
		if name == "" || len(name) > 80 {
			http.Error(w, "Preset name must contain 1 to 80 characters", http.StatusBadRequest)
			return
		}
		if geoip.Presets == nil {
			geoip.Presets = make(map[string][]string)
		}
		geoip.Presets[name] = codes
	}

	if err := validateAdminCountryLists(geoip); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	old := rt.cfg.Server.GeoIP
	rt.cfg.Server.GeoIP = geoip
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.GeoIP = old
		http.Error(w, "Could not save GeoIP settings", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/network/geoip", http.StatusSeeOther)
}

func parseCountryCodes(value string) ([]string, error) {
	seen := make(map[string]struct{})
	codes := make([]string, 0)
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		code := strings.ToUpper(strings.TrimSpace(part))
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return nil, fmt.Errorf("%q must be a two-letter ISO 3166-1 alpha-2 code", part)
		}
		if _, exists := seen[code]; !exists {
			seen[code] = struct{}{}
			codes = append(codes, code)
		}
	}
	return codes, nil
}

func validateAdminCountryLists(geoip config.GeoIPConfig) error {
	for _, codes := range [][]string{geoip.DenyCountries, geoip.AllowCountries} {
		for _, code := range codes {
			if len(code) != 2 || code != strings.ToUpper(code) || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
				return fmt.Errorf("country codes must use uppercase ISO 3166-1 alpha-2 values")
			}
		}
	}
	for name := range geoip.Presets {
		if strings.TrimSpace(name) == "" || len(name) > 80 {
			return fmt.Errorf("preset names must contain 1 to 80 characters")
		}
	}
	for _, codes := range geoip.Presets {
		for _, code := range codes {
			if len(code) != 2 || code != strings.ToUpper(code) || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
				return fmt.Errorf("preset country codes must use uppercase ISO 3166-1 alpha-2 values")
			}
		}
	}
	return nil
}
