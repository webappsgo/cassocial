package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	googleTrackingIDPattern = regexp.MustCompile(`^(UA-\d+-\d+|G-[A-Z0-9]+)$`)
	trackingUUIDPattern     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	trackingDomainPattern   = regexp.MustCompile(`^(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// Validate checks the provider-specific identifiers and endpoint URL.
func (cfg TrackingConfig) Validate() error {
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	cfg.ID = strings.TrimSpace(cfg.ID)
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.Type == "" || cfg.Type == "none" {
		return nil
	}
	switch cfg.Type {
	case "google":
		if !googleTrackingIDPattern.MatchString(cfg.ID) {
			return fmt.Errorf("invalid Google Analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(cfg.ID); err != nil || cfg.ID == "" {
			return fmt.Errorf("matomo/piwik ID must be an integer")
		}
		if cfg.URL == "" {
			return fmt.Errorf("%s requires URL", cfg.Type)
		}
	case "owa":
		if cfg.ID == "" || cfg.URL == "" {
			return fmt.Errorf("owa requires site ID and URL")
		}
	case "fathom":
		if cfg.ID == "" {
			return fmt.Errorf("fathom requires site ID")
		}
	case "plausible":
		if !trackingDomainPattern.MatchString(cfg.ID) {
			return fmt.Errorf("plausible requires a valid domain")
		}
	case "umami":
		if !trackingUUIDPattern.MatchString(cfg.ID) || cfg.URL == "" {
			return fmt.Errorf("umami requires a valid UUID and URL")
		}
	case "simple":
	case "cloudflare":
		if cfg.ID == "" {
			return fmt.Errorf("cloudflare requires beacon token")
		}
	default:
		return fmt.Errorf("unknown tracking type: %s", cfg.Type)
	}
	if cfg.URL != "" {
		parsed, err := url.ParseRequestURI(cfg.URL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil {
			return fmt.Errorf("tracking URL must be an absolute HTTP(S) URL")
		}
	}
	return nil
}
