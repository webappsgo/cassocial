package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// MarshalCommented renders the configuration as YAML with a single-line
// comment (< 140 characters, always ABOVE the setting — see AI.md PART 5
// "YAML Comment Style") above every field. Plain yaml.Marshal(cfg) cannot
// emit these comments, so the document is built manually as a yaml.Node
// tree: each field is encoded into a value node (so the yaml library still
// handles quoting/escaping correctly) with its comment attached as a
// HeadComment on the paired key node.
func (cfg *Config) MarshalCommented() ([]byte, error) {
	portValue := any(cfg.Server.Port)
	if cfg.Server.PortPair && cfg.Server.HTTPSPort > 0 {
		portValue = fmt.Sprintf("%d,%d", cfg.Server.Port, cfg.Server.HTTPSPort)
	}
	limits := cfg.Limit.Clone()
	limits.SetRateLimitSettings(cfg.RateLimit)
	limitSettings := limitNode(limits)
	limitSettings.Content = append(limitSettings.Content, rateLimitNode(cfg.RateLimit).Content...)
	root := mapping(
		field("server", "Server configuration",
			mapping(
				field("port", "HTTP port, or HTTP,HTTPS pair", portValue),
				field("fqdn", "Auto-detected from host", cfg.Server.FQDN),
				field("public_origin", "Absolute public origin for account activation links", cfg.Server.PublicOrigin),
				field("url_detection", "Trusted-proxy domain learning settings", mapping(
					field("learning", "Learn public domains from trusted proxy requests", cfg.Server.URLDetection.Learning),
					field("min_samples", "Minimum requests before wildcard inference", cfg.Server.URLDetection.MinSamples),
					field("sample_window", "Duration used for domain pattern analysis", cfg.Server.URLDetection.SampleWindow),
					field("log_changes", "Log learned domain changes", cfg.Server.URLDetection.LogChanges),
					field("live_reload", "Apply learned URL changes without restart", cfg.Server.URLDetection.LiveReload),
				)),
				field("address", "[::] = all interfaces IPv4/IPv6", cfg.Server.Address),
				field("mode", "production or development", cfg.Server.Mode),
				field("debug", "Enable debug endpoints, pprof, and verbose diagnostics", cfg.Server.Debug),
				field("api_version", "API version prefix (default: v1) - used in /api/{api_version}/ routes", cfg.Server.APIVersion),
				field("baseurl", "URL path prefix for this node", cfg.Server.BaseURL),
				field("ssl", "TLS listener and ACME certificate settings",
					mapping(
						field("enabled", "Enable HTTPS", cfg.Server.SSL.Enabled),
						field("cert", "Optional user-managed certificate chain path", cfg.Server.SSL.CertFile),
						field("key", "Optional user-managed private key path", cfg.Server.SSL.KeyFile),
						field("min_version", "Minimum TLS version: TLS1.2 or TLS1.3", cfg.Server.SSL.MinVersion),
						field("domains", "Certificate domain names", cfg.Server.SSL.Domains),
						field("letsencrypt", "ACME certificate settings; DNS credentials are stored encrypted in secrets.yml",
							mapping(
								field("enabled", "Request and renew certificates with ACME", cfg.Server.SSL.LetsEncrypt.Enabled),
								field("email", "ACME account email", cfg.Server.SSL.LetsEncrypt.Email),
								field("challenge", "http-01, tls-alpn-01, or dns-01", cfg.Server.SSL.LetsEncrypt.Challenge),
								field("staging", "Use the ACME staging server", cfg.Server.SSL.LetsEncrypt.Staging),
								field("dns_provider", "lego DNS provider name for dns-01", cfg.Server.SSL.LetsEncrypt.DNSProvider),
							)),
					)),
				field("trusted_proxies", "Only these peers may supply forwarded request headers",
					mapping(
						field("additional", "Additional proxy IPs, CIDRs, or DNS names", cfg.Server.TrustedProxies.Additional),
						field("client_ip_header", "auto or a pinned supported client-IP header", cfg.Server.TrustedProxies.ClientIPHeader),
					)),
				field("cache", "Memory, Valkey, or Redis cache settings",
					mapping(
						field("type", "none, memory, valkey, or redis", cfg.Server.Cache.Type),
						field("url", "Valkey or Redis URL; credentials are stored in secrets.yml", cfg.Server.Cache.URL),
						field("host", "Cache hostname, IP address, or Unix socket path", cfg.Server.Cache.Host),
						field("port", "Cache port; default 6379", cfg.Server.Cache.Port),
						field("username", "Optional ACL username", cfg.Server.Cache.Username),
						field("password", "Stored in secrets.yml", ""),
						field("db", "Numeric cache database index", cfg.Server.Cache.DB),
						field("tls", "Use TLS for the cache connection", cfg.Server.Cache.TLS),
						field("tls_skip_verify", "Accept an unverified cache TLS certificate", cfg.Server.Cache.TLSSkipVerify),
						field("tls_ca", "Private CA file inside config_dir/ssl", cfg.Server.Cache.TLSCA),
						field("tls_cert", "Client certificate file inside config_dir/ssl", cfg.Server.Cache.TLSCert),
						field("tls_key", "Client private-key file inside config_dir/ssl", cfg.Server.Cache.TLSKey),
						field("pool_size", "Maximum cache connections", cfg.Server.Cache.PoolSize),
						field("min_idle", "Minimum idle cache connections", cfg.Server.Cache.MinIdle),
						field("timeout", "Cache operation timeout", cfg.Server.Cache.Timeout),
						field("prefix", "Prefix for application cache keys", cfg.Server.Cache.Prefix),
						field("ttl", "Default cache entry lifetime", cfg.Server.Cache.TTL),
						field("cluster", "Use Valkey or Redis Cluster", cfg.Server.Cache.Cluster),
						field("cluster_nodes", "Valkey or Redis Cluster seed addresses", cfg.Server.Cache.ClusterNodes),
					)),
				field("healthz", "Optional /healthz root compatibility alias (canonical route stays /server/healthz)",
					mapping(
						field("root", "When true, mount /healthz to the SAME handler as /server/healthz (never redirect)",
							mapping(
								field("enabled", "", cfg.Server.Healthz.Root.Enabled),
							)),
					)),
				field("contact", "Public report recipients; admin email is never exposed", contactNode(cfg.Server.Contact)),
				field("security", "Security policy",
					mapping(
						field("mfa", "Administrator multi-factor authentication requirements", mapping(
							field("enabled", "Require an enrolled MFA factor for administrator sessions and API tokens", cfg.Server.Security.MFA.Enabled),
							field("methods", "Allowed administrator MFA enrollment methods", cfg.Server.Security.MFA.Methods),
						)),
						field("account_lockout", "Soft, hard, and permanent per-account login lockout thresholds", mapping(
							field("soft_lock_attempts", "Failures before a temporary 15-minute lock", cfg.Server.Security.AccountLockout.SoftLockAttempts),
							field("soft_lock_window", "Rolling window for the soft lock", cfg.Server.Security.AccountLockout.SoftLockWindow),
							field("soft_lock_duration", "Soft lock duration", cfg.Server.Security.AccountLockout.SoftLockDuration),
							field("hard_lock_attempts", "Failures before a temporary one-hour lock", cfg.Server.Security.AccountLockout.HardLockAttempts),
							field("hard_lock_window", "Rolling window for the hard lock", cfg.Server.Security.AccountLockout.HardLockWindow),
							field("hard_lock_duration", "Hard lock duration", cfg.Server.Security.AccountLockout.HardLockDuration),
							field("permanent_lock_attempts", "Failures before a permanent account lock", cfg.Server.Security.AccountLockout.PermanentLockAttempts),
							field("permanent_lock_window", "Rolling window for the permanent lock", cfg.Server.Security.AccountLockout.PermanentLockWindow),
						)),
						field("ip_block", "Automatic IP blocking and escalation policy", mapping(
							field("enabled", "Enable automatic IP blocking", cfg.Server.Security.IPBlock.Enabled),
							field("escalation", "Increase block duration for repeat offenders", cfg.Server.Security.IPBlock.Escalation),
							field("first_duration", "Duration of the first automatic block", cfg.Server.Security.IPBlock.FirstDuration),
							field("max_duration", "Maximum automatic block duration", cfg.Server.Security.IPBlock.MaxDuration),
						)),
						field("password", "Password strength, expiry, and reuse policy", mapping(
							field("min_length", "Minimum password length", cfg.Server.Security.Password.MinLength),
							field("require_uppercase", "Require an uppercase letter", cfg.Server.Security.Password.RequireUpper),
							field("require_lowercase", "Require a lowercase letter", cfg.Server.Security.Password.RequireLower),
							field("require_number", "Require a number", cfg.Server.Security.Password.RequireNumber),
							field("require_special", "Require a special character", cfg.Server.Security.Password.RequireSpecial),
							field("max_age_days", "Days before password changes are required; zero disables expiry", cfg.Server.Security.Password.MaxAgeDays),
							field("history_count", "Number of previous passwords rejected for reuse; zero disables history", cfg.Server.Security.Password.HistoryCount),
						)),
						field("allowlist", "Trusted IPs and CIDRs that bypass network blocking", cfg.Server.Security.Allowlist),
						field("blocklists", "External IP and domain blocklist sources and enforcement", mapping(
							field("enabled", "Enable blocklist enforcement", cfg.Server.Security.Blocklists.Enabled),
							field("auto_update", "Refresh enabled blocklists on the scheduler", cfg.Server.Security.Blocklists.AutoUpdate),
							field("extra_sources", "Operator-managed HTTPS IP or domain sources", cfg.Server.Security.Blocklists.ExtraSources),
							field("action", "reject with 403 or drop the connection", cfg.Server.Security.Blocklists.Action),
							field("reject_message", "Optional custom message for blocked requests", cfg.Server.Security.Blocklists.RejectMessage),
							field("log_blocked", "Record blocked requests in the security log", cfg.Server.Security.Blocklists.LogBlocked),
						)),
					)),
				field("geoip", "GeoIP lookup and country risk policy",
					mapping(
						field("deny_countries", "Countries to deny when allow_countries is empty", cfg.Server.GeoIP.DenyCountries),
						field("allow_countries", "Countries allowed exclusively; takes precedence over deny_countries", cfg.Server.GeoIP.AllowCountries),
						field("presets", "Named operator-defined country lists", cfg.Server.GeoIP.Presets),
					)),
				field("i2p", "Optional I2P eepsite; enabled by default only in application containers",
					mapping(
						field("enabled", "Enable I2P hosting", cfg.Server.I2P.Enabled),
						field("expose", "Advertise the I2P address through autodiscovery", cfg.Server.I2P.Expose),
						field("binary", "i2pd binary path; empty selects from standard locations and PATH", cfg.Server.I2P.Binary),
						field("sam_address", "External SAM bridge used when i2pd is unavailable", cfg.Server.I2P.SAMAddress),
						field("virtual_port", "I2P eepsite virtual port", cfg.Server.I2P.VirtualPort),
						field("inbound_length", "Inbound tunnel hops (0-7)", cfg.Server.I2P.InboundLength),
						field("outbound_length", "Outbound tunnel hops (0-7)", cfg.Server.I2P.OutboundLength),
						field("inbound_quantity", "Parallel inbound tunnels (1-16)", cfg.Server.I2P.InboundQuantity),
						field("outbound_quantity", "Parallel outbound tunnels (1-16)", cfg.Server.I2P.OutboundQuantity),
						field("signature_type", "SAM destination signature type (0 or 7)", cfg.Server.I2P.SignatureType),
						field("bootstrap_timeout", "Seconds to wait for I2P tunnels (30-600)", cfg.Server.I2P.BootstrapTimeout),
					)),
				field("user", "System user the server runs as", cfg.Server.User),
				field("group", "System group the server runs as", cfg.Server.Group),
				field("pidfile", "Write a PID file on start", cfg.Server.PIDFile),
				field("daemonize", "Daemonize on start; default false since service managers prefer foreground", cfg.Server.Daemonize),
				field("notifications", "Notification delivery settings",
					mapping(
						field("webui", "Always-available in-app toast behavior",
							mapping(
								field("position", "Toast corner: top-right, top-left, bottom-right, or bottom-left", cfg.Server.Notifications.WebUI.Position),
								field("duration", "Success and info toast seconds; zero means manual dismissal", cfg.Server.Notifications.WebUI.Duration),
								field("warning_duration", "Warning toast seconds; zero means manual dismissal", cfg.Server.Notifications.WebUI.WarningDuration),
							)),
						field("email", "Email notifications are enabled only when SMTP is working",
							mapping(
								field("events", "Per-event email notification defaults", cfg.Server.Notifications.Email.Events),
							)),
					)),
				field("database", "Database connection settings",
					mapping(
						field("driver", "sqlite, libsql, postgres, mysql, or mssql", cfg.Database.Driver),
						field("url", "Connection string (overrides host/port/name/user/password when set)", cfg.Database.URL),
						field("host", "Database host (ignored for sqlite)", cfg.Database.Host),
						field("port", "Database port (ignored for sqlite)", cfg.Database.Port),
						field("name", "Database name, or for sqlite the file path", cfg.Database.Name),
						field("user", "Database user (ignored for sqlite)", cfg.Database.User),
						field("password", "Database password (ignored for sqlite)", cfg.Database.Password),
						field("ssl_mode", "Database TLS mode (ignored for sqlite)", cfg.Database.SSLMode),
						field("max_connections", "Maximum open connections", cfg.Database.MaxConns),
						field("max_idle_connections", "Maximum idle connections", cfg.Database.MaxIdleConns),
					)),
			)),
		field("logging", "Logging settings",
			mapping(
				field("level", "debug, info, warn, or error", cfg.Logging.Level),
				field("format", "text or json", cfg.Logging.Format),
			)),
		field("cassocial", "Cassocial-specific settings",
			mapping(
				field("site_name", "Site name shown throughout the UI", cfg.Cassocial.SiteName),
				field("site_description", "Site description used for page metadata", cfg.Cassocial.SiteDescription),
				field("max_profiles_per_user", "Maximum profiles a single user may create", cfg.Cassocial.MaxProfilesPerUser),
				field("max_links_per_profile", "Maximum links a single profile may contain", cfg.Cassocial.MaxLinksPerProfile),
			)),
		field("data", "External security database sources", mapping(
			field("cve", "NVD vulnerability database", mapping(
				field("source", "HTTPS NVD API endpoint", cfg.Data.CVE.Source),
				field("filter_by_cpe", "Filter using verified dependency CPE mappings", cfg.Data.CVE.FilterByCPE),
				field("api_key", "Stored only in secrets.yml", ""),
			)),
			field("trivy", "Optional Trivy vulnerability database", mapping(
				field("enabled", "Update the Trivy database with cve_update", cfg.Data.Trivy.Enabled),
				field("source", "OCI registry/repository:tag reference", cfg.Data.Trivy.Source),
			)),
		)),
		field("limit", "HTTP request limits and rate limiting", limitSettings),
		field("features", "Enabled product feature limits and policies", mapping(
			field("custom_domains", "Custom domain validation and ownership limits", mapping(
				field("max_domains_per_user", "Maximum domains per user; zero means unlimited", cfg.Features.CustomDomains.MaxDomainsPerUser),
				field("max_domains_per_org", "Maximum domains per organization; zero means unlimited", cfg.Features.CustomDomains.MaxDomainsPerOrg),
				field("require_ssl", "Require TLS on every custom domain", cfg.Features.CustomDomains.RequireSSL),
				field("allow_apex", "Allow apex domains", cfg.Features.CustomDomains.AllowApex),
				field("allow_subdomain", "Allow subdomains", cfg.Features.CustomDomains.AllowSubdomain),
				field("allow_wildcard", "Allow wildcard domains", cfg.Features.CustomDomains.AllowWildcard),
				field("verification_ttl", "Custom domain verification token lifetime", cfg.Features.CustomDomains.VerificationTTL),
				field("reserved", "Reserved domains that users cannot claim", cfg.Features.CustomDomains.Reserved),
				field("blocked_patterns", "Regular expressions for blocked domain names", cfg.Features.CustomDomains.BlockedPatterns),
			)),
		)),
	)
	root.Content = append(root.Content, field("cluster", "Cluster node identity and shared cluster settings", mapping(
		field("node_id", "Stable identity of this cluster node", cfg.Cluster.NodeID),
		field("display_name", "Node name shown to administrators", cfg.Cluster.DisplayName),
		field("public_url", "Public URL used to contact this node", cfg.Cluster.PublicURL),
		field("prune_after", "Remove nodes without a heartbeat for this duration", cfg.Cluster.PruneAfter),
	))...)
	root.Content = append(root.Content, field("tor", "Tor hidden service and outbound network settings", mapping(
		field("enabled", "Start the hidden service when a Tor binary is available", cfg.Tor.Enabled),
		field("binary", "Tor binary path; empty selects from PATH", cfg.Tor.Binary),
		field("expose", "Advertise the onion address through autodiscovery", cfg.Tor.Expose),
		field("contact_email", "Contact address shown on Tor responses", cfg.Tor.ContactEmail),
		field("use_network", "Use Tor for outbound requests", cfg.Tor.UseNetwork),
		field("allow_user_preference", "Allow users to choose Tor outbound networking", cfg.Tor.AllowUserPreference),
	))...)
	root.Content = append(root.Content, field("user", "Regular User account policy", mapping(
		field("password_reset_ttl", "Single-use password reset link lifetime", cfg.Server.Auth.PasswordResetTTL),
		field("auth", "Authentication settings shared by account login flows", mapping(
			field("partial_session_ttl", "Mid-login second-factor handoff lifetime", cfg.Server.Auth.PartialSessionTTL),
			field("require_2fa", "Require an allowed second factor for Regular Users", cfg.Server.Auth.Require2FA),
			field("allow_2fa", "Allow Regular Users to enroll second factors", cfg.Server.Auth.Allow2FA),
		)),
	))...)
	root.Content = append(root.Content, field("security", "Security report retention policy", mapping(
		field("reports", "Coordinated disclosure report settings", mapping(
			field("retention_days", "Days to retain closed reports", cfg.Server.Security.Reports.RetentionDays),
		)),
	))...)
	root.Content = append(root.Content, field("notify", "Canonical notification delivery settings", mapping(
		field("email", "SMTP transport and sender identity; password is stored in secrets.yml", mapping(
			field("smtp_host", "Empty means detect a local SMTP relay", cfg.Server.Notifications.Email.SMTP.Host),
			field("smtp_port", "SMTP port; default 587", cfg.Server.Notifications.Email.SMTP.Port),
			field("smtp_username", "Optional SMTP authentication username", cfg.Server.Notifications.Email.SMTP.Username),
			field("smtp_password", "Stored only in secrets.yml", ""),
			field("smtp_tls", "TLS mode: auto, starttls, tls, or none", cfg.Server.Notifications.Email.SMTP.TLS),
			field("from_name", "Sender display name; defaults to the site title", cfg.Server.Notifications.Email.From.Name),
			field("from_email", "Sender address; defaults to no-reply@{fqdn}", cfg.Server.Notifications.Email.From.Email),
		)),
	))...)
	for _, marshal := range []func() ([]byte, error){
		cfg.MarshalPagesCommented,
		cfg.MarshalPrivacyCommented,
		cfg.MarshalAccountsCommented,
		cfg.MarshalMaintenanceCommented,
		cfg.MarshalBrandingCommented,
		cfg.MarshalWebCommented,
	} {
		data, err := marshal()
		if err != nil {
			return nil, fmt.Errorf("marshal complete configuration: %w", err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 {
			return nil, fmt.Errorf("decode complete configuration section")
		}
		mergeYAMLMapping(root, document.Content[0])
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func limitNode(limits LimitConfig) *yaml.Node {
	node := mapping(
		field("max_body_size", "Maximum request body size", limits.MaxBodySize),
		field("read_timeout", "HTTP read timeout", limits.ReadTimeout),
		field("write_timeout", "HTTP write timeout", limits.WriteTimeout),
		field("idle_timeout", "HTTP keep-alive idle timeout", limits.IdleTimeout),
	)
	if limits.MaxActiveRequests != nil {
		node.Content = append(node.Content, field("max_active_requests", "Maximum concurrent HTTP requests", *limits.MaxActiveRequests)...)
	}
	return node
}

// ClusterSharedSettings returns every merged configuration value that is
// shared between cluster nodes, keyed by its dotted YAML path.
func (cfg *Config) ClusterSharedSettings() (map[string]any, error) {
	data, err := cfg.MarshalCommented()
	if err != nil {
		return nil, fmt.Errorf("marshal merged cluster configuration: %w", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("decode merged cluster configuration: %w", err)
	}
	settings := make(map[string]any)
	if err := flattenClusterSettings(settings, "", root); err != nil {
		return nil, err
	}
	if len(settings) == 0 {
		return nil, fmt.Errorf("merged configuration has no shared settings")
	}
	return settings, nil
}

// FilterClusterSharedSettings removes values that must remain local to a node.
func FilterClusterSharedSettings(values map[string]any) map[string]any {
	settings := make(map[string]any, len(values))
	for key, value := range values {
		if !isNodeLocalClusterSetting(key) {
			settings[key] = value
		}
	}
	return settings
}

// DecodeClusterSetting decodes one JSON-encoded shared value without changing
// integer values into floating-point values before YAML serialization.
func DecodeClusterSetting(encoded string) (any, error) {
	if !json.Valid([]byte(encoded)) {
		return nil, errors.New("shared configuration value is not valid JSON")
	}
	var value any
	if err := yaml.Unmarshal([]byte(encoded), &value); err != nil {
		return nil, fmt.Errorf("decode shared configuration value: %w", err)
	}
	return value, nil
}

// EncodeClusterSetting applies YAML field and custom-marshaler rules before
// encoding a value for the JSON-text srv_config column.
func EncodeClusterSetting(value any) (string, error) {
	data, err := yaml.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("marshal shared configuration value: %w", err)
	}
	var normalized any
	if err := yaml.Unmarshal(data, &normalized); err != nil {
		return "", fmt.Errorf("normalize shared configuration value: %w", err)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", fmt.Errorf("encode shared configuration value: %w", err)
	}
	return string(encoded), nil
}

func flattenClusterSettings(settings map[string]any, prefix string, values map[string]any) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		value := values[key]
		if child, ok := value.(map[string]any); ok && len(child) != 0 {
			if err := flattenClusterSettings(settings, path, child); err != nil {
				return err
			}
			continue
		}
		if isNodeLocalClusterSetting(path) {
			continue
		}
		settings[path] = value
	}
	return nil
}

func isNodeLocalClusterSetting(path string) bool {
	if strings.HasPrefix(path, "debug.") || strings.HasPrefix(path, "db.") ||
		strings.HasPrefix(path, "cache.") || strings.HasPrefix(path, "ssl.") ||
		strings.HasPrefix(path, "proxy.") || strings.HasPrefix(path, "server.database.") ||
		strings.HasPrefix(path, "server.cache.") || strings.HasPrefix(path, "server.ssl.") ||
		strings.HasPrefix(path, "server.trusted_proxies.") {
		return true
	}
	switch path {
	case "server.port", "server.address", "server.fqdn", "server.mode", "server.api_version",
		"server.baseurl", "server.pid", "server.pidfile", "server.daemonize", "server.debug",
		"cluster.node_id", "cluster.display_name", "cluster.public_url":
		return true
	default:
		return false
	}
}

func mergeYAMLMapping(target, source *yaml.Node) {
	if target.Kind != yaml.MappingNode || source.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(source.Content); index += 2 {
		key, value := source.Content[index], source.Content[index+1]
		matched := false
		for targetIndex := 0; targetIndex+1 < len(target.Content); targetIndex += 2 {
			if target.Content[targetIndex].Value != key.Value {
				continue
			}
			if target.Content[targetIndex+1].Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
				mergeYAMLMapping(target.Content[targetIndex+1], value)
			} else {
				target.Content[targetIndex+1] = value
			}
			matched = true
			break
		}
		if !matched {
			target.Content = append(target.Content, key, value)
		}
	}
}

// MarshalBrandingCommented renders the branding section of the configuration.
func (cfg *Config) MarshalBrandingCommented() ([]byte, error) {
	content := mapping(
		pageContentField("header", "HTML appended to the public header", cfg.Server.Branding.Content.Header),
		pageContentField("about", "Content appended to the built-in About page", cfg.Server.Branding.Content.About),
		pageContentField("privacy", "Content appended to the built-in Privacy page", cfg.Server.Branding.Content.Privacy),
	)
	footer := cfg.Server.Branding.Content.Footer
	if footer.Format != "" || footer.Body != nil {
		content.Content = append(content.Content, pageContentField("footer", "Sanitized HTML rendered above the application footer", footer)...)
	}
	content.Content = append(content.Content, pageContentField("terms", "Replacement Terms page content", cfg.Server.Branding.Content.Terms)...)
	root := mapping(field("server", "Shared site presentation settings", mapping(
		field("branding", "Site branding and project page content", mapping(
			field("title", "Site title", cfg.Server.Branding.Title),
			field("tagline", "Short tagline: one string for every language or a language-to-string map", cfg.Server.Branding.Tagline),
			field("description", "Site description: one string for every language or a language-to-string map", cfg.Server.Branding.Description),
			field("content", "Operator-provided page content", content),
		)),
		field("seo", "Search engine metadata", mapping(field("keywords", "Search engine keywords", cfg.Server.SEO.Keywords))),
	)))
	root.Content = append(root.Content, field("web", "Frontend appearance settings", mapping(
		field("ui", "Theme preference", mapping(field("theme", "dark, light, or auto", cfg.Web.UI.Theme))),
	))...)
	return marshalYAMLNode(root)
}

func pageContentField(key, comment string, page PageContentConfig) []*yaml.Node {
	if page.Format == "" && page.Body == nil {
		return nil
	}
	return field(key, comment, mapping(
		field("format", "md, html or txt", page.Format),
		field("body", "Content, optionally localized by language", page.Body),
	))
}

// MarshalWebCommented renders the web section of the configuration.
func (cfg *Config) MarshalWebCommented() ([]byte, error) {
	root := mapping(field("web", "Frontend and disclosure security settings", mapping(
		field("cors", "Allowed CORS origin(s)", cfg.Web.CORS),
		field("csrf", "Frontend cookie-session CSRF protection", mapping(
			field("enabled", "Disable only for API-only deployments", cfg.Web.CSRF.Enabled),
			field("token_length", "Random token bytes", cfg.Web.CSRF.TokenLength),
			field("cookie_name", "Double-submit cookie name", cfg.Web.CSRF.CookieName),
			field("header_name", "Double-submit request header name", cfg.Web.CSRF.HeaderName),
			field("secure", "auto, true, or false", cfg.Web.CSRF.Secure),
			field("exempt_paths", "Frontend paths exempt from token validation", cfg.Web.CSRF.ExemptPaths),
		)),
		field("security", "Security disclosure and public-key publication settings", mapping(
			field("report_url", "Primary source-code vulnerability reporting URL", cfg.Web.Security.ReportURL),
			field("keyservers", "Bare host names where the public key is published", cfg.Web.Security.Keyservers),
			field("policy", "Markdown disclosure policy; empty uses the built-in policy", cfg.Web.Security.Policy),
		)),
		field("reports", "Anonymous browser report ingestion limits", mapping(
			field("rate_limit_per_minute", "Shared per-IP token refill rate", cfg.Web.Reports.RateLimitPerMinute),
			field("rate_limit_per_ip_burst", "Shared per-IP token bucket capacity", cfg.Web.Reports.RateLimitPerIPBurst),
		)),
		field("csp", "Content Security Policy reporting", mapping(
			field("enabled", "Enable the Content Security Policy response header", cfg.Web.CSP.Enabled),
			field("reports_enabled", "Enable CSP report directives", cfg.Web.CSP.ReportsEnabled),
			field("reports_sample_rate", "Fraction of CSP reports logged", cfg.Web.CSP.ReportsSampleRate),
		)),
		field("hsts", "HTTP Strict Transport Security", mapping(
			field("enabled", "Enable the Strict-Transport-Security response header", cfg.Web.HSTS.Enabled),
			field("max_age_seconds", "HSTS max-age in seconds; zero disables the policy", cfg.Web.HSTS.MaxAgeSeconds),
		)),
		field("headers", "Browser reporting headers", mapping(
			field("nel", "Network Error Logging", mapping(
				field("sample_rate", "Fraction of network error reports sampled", cfg.Web.Headers.NEL.SampleRate),
			)),
		)),
		field("announcements", "Scheduled site-wide announcements", mapping(
			field("enabled", "Render active announcement banners", cfg.Web.Announcements.Enabled),
			field("messages", "Announcement messages and active windows", announcementMessagesNode(cfg.Web.Announcements.Messages)),
		)),
	)))
	return marshalYAMLNode(root)
}

// MarshalURLCommented renders the URL origin setting for save-area ownership.
func (cfg *Config) MarshalURLCommented() ([]byte, error) {
	return marshalYAMLNode(mapping(field("server", "Server URL settings", mapping(
		field("public_origin", "Absolute public origin for account activation links", cfg.Server.PublicOrigin),
		field("url_detection", "Trusted-proxy domain learning settings", mapping(
			field("learning", "Learn public domains from trusted proxy requests", cfg.Server.URLDetection.Learning),
			field("min_samples", "Minimum requests before wildcard inference", cfg.Server.URLDetection.MinSamples),
			field("sample_window", "Duration used for domain pattern analysis", cfg.Server.URLDetection.SampleWindow),
			field("log_changes", "Log learned domain changes", cfg.Server.URLDetection.LogChanges),
			field("live_reload", "Apply learned URL changes without restart", cfg.Server.URLDetection.LiveReload),
		)),
	))))
}

// MarshalSSLCommented renders TLS listener and certificate settings.
func (cfg *Config) MarshalSSLCommented() ([]byte, error) {
	return marshalYAMLNode(mapping(field("server", "TLS listener settings", mapping(
		field("ssl", "HTTPS listener and certificate settings", mapping(
			field("enabled", "Enable HTTPS", cfg.Server.SSL.Enabled),
			field("cert", "Optional user-managed certificate chain path", cfg.Server.SSL.CertFile),
			field("key", "Optional user-managed private key path", cfg.Server.SSL.KeyFile),
			field("min_version", "Minimum TLS version: TLS1.2 or TLS1.3", cfg.Server.SSL.MinVersion),
			field("domains", "Certificate domain names", cfg.Server.SSL.Domains),
			field("letsencrypt", "ACME certificate settings; DNS credentials are stored encrypted in secrets.yml", mapping(
				field("enabled", "Request and renew certificates with ACME", cfg.Server.SSL.LetsEncrypt.Enabled),
				field("email", "ACME account email", cfg.Server.SSL.LetsEncrypt.Email),
				field("challenge", "http-01, tls-alpn-01, or dns-01", cfg.Server.SSL.LetsEncrypt.Challenge),
				field("staging", "Use the ACME staging server", cfg.Server.SSL.LetsEncrypt.Staging),
				field("dns_provider", "lego DNS provider name for dns-01", cfg.Server.SSL.LetsEncrypt.DNSProvider),
			)),
		)),
	))))
}

func announcementMessagesNode(messages []AnnouncementMessage) *yaml.Node {
	items := make([]*yaml.Node, 0, len(messages))
	for _, message := range messages {
		items = append(items, mapping(
			field("id", "Stable visitor dismissal identifier", message.ID),
			field("type", "warning, info, error, or success", message.Type),
			field("title", "Short announcement title", message.Title),
			field("message", "Announcement body", message.Message),
			field("start", "ISO 8601 UTC start time", message.Start),
			field("end", "ISO 8601 UTC end time", message.End),
			field("dismissible", "Allow visitors to dismiss this announcement", message.Dismissible),
		))
	}
	return &yaml.Node{Kind: yaml.SequenceNode, Content: items}
}

func marshalYAMLNode(root *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalMaintenanceCommented renders the maintenance section of the configuration.
func (cfg *Config) MarshalMaintenanceCommented() ([]byte, error) {
	root := mapping(field("server", "Shared application settings", mapping(
		field("maintenance", "Self-healing and disk-pressure policy",
			mapping(
				field("self_healing", "Always-on recovery retry policy",
					mapping(
						field("retry_interval", "Seconds between recovery attempts", cfg.Server.Maintenance.SelfHealing.RetryInterval),
						field("max_attempts", "Failed attempts before operator action; zero retries forever", cfg.Server.Maintenance.SelfHealing.MaxAttempts),
					)),
				field("cleanup", "Disk-pressure cleanup thresholds",
					mapping(
						field("disk_threshold", "Start cleanup at this disk usage percentage", cfg.Server.Maintenance.Cleanup.DiskThreshold),
						field("log_retention_days", "Remove logs older than this many days during cleanup", cfg.Server.Maintenance.Cleanup.LogRetentionDays),
					)),
				field("notify", "Maintenance transition notifications",
					mapping(
						field("on_enter", "Notify when entering maintenance mode", cfg.Server.Maintenance.Notify.OnEnter),
						field("on_exit", "Notify when leaving maintenance mode", cfg.Server.Maintenance.Notify.OnExit),
					)),
			)),
		field("scheduler", "Built-in task scheduler", schedulerNode(cfg.Server.Scheduler)),
		field("update", "Server release channel and update policy", mapping(
			field("branch", "stable, beta, or devel; daily, rolling, dev, and development normalize to devel", cfg.Server.Update.Branch),
			field("auto_install", "Stage scheduled updates when permitted by startup privilege rules", cfg.Server.Update.AutoInstall),
			field("defer_days", "Scheduled stable/beta release age gate from 0 to 365 days", cfg.Server.Update.DeferDays),
			field("cli_min_version", "Minimum supported CLI version", cfg.Server.Update.CLIMinVersion),
			field("agent_min_version", "Minimum supported agent version", cfg.Server.Update.AgentMinVersion),
		)),
		field("backup", "Automated backup and encryption settings",
			mapping(
				field("retention", "Full-backup and archive storage retention policy",
					mapping(
						field("max_backups", "Daily full backups to keep (1-365)", cfg.Server.Backup.Retention.MaxBackups),
						field("keep_weekly", "Sunday backups to keep; zero disables", cfg.Server.Backup.Retention.KeepWeekly),
						field("keep_monthly", "First-of-month backups to keep; zero disables", cfg.Server.Backup.Retention.KeepMonthly),
						field("keep_yearly", "January 1 backups to keep; zero disables", cfg.Server.Backup.Retention.KeepYearly),
						field("max_total_size", "Hard backup storage limit as bytes or a volume percentage", cfg.Server.Backup.Retention.MaxTotalSize),
					)),
				field("encryption", "Backup encryption settings; password is stored in secrets.yml",
					mapping(field("enabled", "Encrypt scheduled backups when a password is configured", cfg.Server.Backup.Encryption.Enabled))),
			)),
		field("restore", "Limits applied before and during backup archive extraction",
			mapping(
				field("max_archive_size", "Maximum compressed archive size", cfg.Server.Restore.MaxArchiveSize),
				field("max_expanded_size", "Maximum total expanded size", cfg.Server.Restore.MaxExpandedSize),
				field("max_files", "Maximum number of files in an archive", cfg.Server.Restore.MaxFiles),
				field("max_file_size", "Maximum size of any extracted file", cfg.Server.Restore.MaxFileSize),
				field("max_ratio", "Maximum expanded-to-compressed ratio", cfg.Server.Restore.MaxRatio),
			)),
	)))
	root.Content = append(root.Content, field("cli", "Client binary distribution settings", mapping(
		field("binary_download", "Operator-provisioned CLI release files", mapping(
			field("dir", "Directory containing release binaries", cfg.CLI.BinaryDownload.Dir),
			field("require_auth", "Require bearer authentication to download CLI binaries", cfg.CLI.BinaryDownload.RequireAuth),
		)),
	))...)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalAccountsCommented renders the account section of the configuration.
func (cfg *Config) MarshalAccountsCommented() ([]byte, error) {
	root := mapping(field("server", "Shared application settings", mapping(
		field("admin_path", "Admin panel path segment", cfg.Server.AdminPath),
		field("admin", "Server Admin panel settings", mapping(
			field("email", "Private fallback recipient for Server Admin notices", cfg.Server.Admin.Email),
		)),
		field("auth", "External identity provider settings", mapping(
			field("oidc", "OpenID Connect providers; family is off by default", mapping(
				field("enabled", "Enable OIDC providers that are individually enabled", cfg.Server.Auth.OIDC.Enabled),
				field("providers", "Named OIDC providers and claim mappings", publicOIDCProviders(cfg.Server.Auth.OIDC.Providers)),
			)),
			field("ldap", "LDAP directory providers; family is off by default", mapping(
				field("enabled", "Enable LDAP providers that are individually enabled", cfg.Server.Auth.LDAP.Enabled),
				field("providers", "Named LDAP providers, directory mappings and transport policy", publicLDAPProviders(cfg.Server.Auth.LDAP.Providers)),
			)),
			field("saml", "SAML 2.0 service providers; family is off by default", mapping(
				field("enabled", "Enable SAML providers that are individually enabled", cfg.Server.Auth.SAML.Enabled),
				field("providers", "Named SAML providers, assertion mappings and service-provider settings", publicSAMLProviders(cfg.Server.Auth.SAML.Providers)),
			)),
		)),
		field("users", "Regular User accounts, separate from Server Admins", mapping(
			field("enabled", "Enable Regular User account features", cfg.Server.Users.Enabled),
			field("username_blocklist_extra", "Additional exact normalized Regular User names to block", cfg.Server.Users.UsernameBlocklistExtra),
			field("roles", "Available Regular User roles; built-in permissions are immutable", mapping(
				field("available", "Built-in and configured custom role slugs", cfg.Server.Users.Roles.Available),
				field("default", "Role assigned to public registrations", cfg.Server.Users.Roles.Default),
				field("permissions", "Permission lists for custom roles only", cfg.Server.Users.Roles.Permissions),
			)),
			field("registration", "Public account creation policy", mapping(
				field("mode", "open permits public registration; private requires an admin invite", cfg.Server.Users.Registration.Mode),
				field("require_email_verification", "Requires working SMTP; otherwise new addresses are auto-verified", cfg.Server.Users.Registration.RequireEmailVerification),
				field("allowed_domains", "Email domains allowed for open registration; empty allows all domains", cfg.Server.Users.Registration.AllowedDomains),
				field("blocked_domains", "Email domains blocked for open registration", cfg.Server.Users.Registration.BlockedDomains),
				field("invite_expiration", "Validity period for user invitation links: 1h, 6h, 24h, 48h or 7d", cfg.Server.Users.Registration.InviteExpiration),
			)),
		)),
	)))
	root.Content = append(root.Content, field("user", "Regular User account policy", mapping(
		field("password_reset_ttl", "Single-use password reset link lifetime", cfg.Server.Auth.PasswordResetTTL),
		field("auth", "Regular User two-factor policy", mapping(
			field("partial_session_ttl", "Mid-login second-factor handoff lifetime", cfg.Server.Auth.PartialSessionTTL),
			field("require_2fa", "Require an allowed second factor for Regular Users", cfg.Server.Auth.Require2FA),
			field("allow_2fa", "Allow Regular Users to enroll second factors", cfg.Server.Auth.Allow2FA),
		)),
	))...)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func publicOIDCProviders(providers OIDCProviders) OIDCProviders {
	result := append(OIDCProviders(nil), providers...)
	for index := range result {
		result[index].ClientSecret = ""
	}
	return result
}

func publicLDAPProviders(providers LDAPProviders) LDAPProviders {
	result := append(LDAPProviders(nil), providers...)
	for index := range result {
		result[index].BindPassword = ""
	}
	return result
}

func publicSAMLProviders(providers SAMLProviders) SAMLProviders {
	result := append(SAMLProviders(nil), providers...)
	for index := range result {
		result[index].SPPrivateKeyPEM = ""
		result[index].SPPrivateKeyPEMNext = ""
	}
	return result
}

// MarshalPrivacyCommented renders the privacy section of the configuration.
func (cfg *Config) MarshalPrivacyCommented() ([]byte, error) {
	root := mapping(field("server", "Shared application settings", mapping(
		field("privacy", "Privacy settings and deployment-specific data policies", privacyNode(cfg.Server.Privacy)),
		field("compliance", "Enabled data protection standards", mapping(
			field("gdpr", "Enable GDPR protections", cfg.Server.Compliance.GDPR),
			field("ccpa", "Enable CCPA protections", cfg.Server.Compliance.CCPA),
			field("hipaa", "Enable HIPAA protections", cfg.Server.Compliance.HIPAA),
			field("soc2", "Enable SOC 2 protections", cfg.Server.Compliance.SOC2),
			field("pci_dss", "Enable PCI DSS protections", cfg.Server.Compliance.PCIDSS),
			field("iso27001", "Enable ISO 27001 protections", cfg.Server.Compliance.ISO27001),
			field("fedramp", "Enable FedRAMP protections", cfg.Server.Compliance.FedRAMP),
			field("lgpd", "Enable LGPD protections", cfg.Server.Compliance.LGPD),
			field("pipeda", "Enable PIPEDA protections", cfg.Server.Compliance.PIPEDA),
			field("appi", "Enable APPI protections", cfg.Server.Compliance.APPI),
			field("pdpa", "Enable PDPA protections", cfg.Server.Compliance.PDPA),
		)),
		field("tracking", "Analytics provider configuration", mapping(
			field("type", "Provider type; empty or none disables tracking", cfg.Server.Tracking.Type),
			field("id", "Provider site or tracking identifier", cfg.Server.Tracking.ID),
			field("url", "Self-hosted provider URL when required", cfg.Server.Tracking.URL),
		)),
	)))
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalPagesCommented renders the pages section of the configuration.
func (cfg *Config) MarshalPagesCommented() ([]byte, error) {
	root := mapping(field("server", "Shared application settings", mapping(
		field("pages", "Public page behavior", mapping(
			field("contact", "Contact form and antispam policy", mapping(
				field("enabled", "Expose the report form", cfg.Server.Pages.Contact.Enabled),
				field("captcha", "simple, recaptcha, or hcaptcha", cfg.Server.Pages.Contact.Captcha),
				field("captcha_site_key", "Public provider site key", cfg.Server.Pages.Contact.CaptchaSiteKey),
				field("antispam", "Server-side antispam policy", antispamNode(cfg.Server.Pages.Contact.Antispam)),
				field("success_message", "Confirmation shown after successful delivery", cfg.Server.Pages.Contact.SuccessMessage),
			)),
			field("help", "Application usage documentation", mapping(
				field("content", "Help page content in Markdown", cfg.Server.Pages.Help.Content),
				field("mcp", "Project-specific MCP guide in Markdown", cfg.Server.Pages.Help.MCP),
			)),
		)),
	)))
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// schedulerNode builds the scheduler mapping node, including the per-task
// sub-mapping, in a stable (sorted) task order.
func schedulerNode(s SchedulerConfig) *yaml.Node {
	defaultTasks := defaultSchedulerTasks()
	names := make([]string, 0, len(s.Tasks))
	for name := range s.Tasks {
		names = append(names, name)
	}
	sort.Strings(names)

	var taskEntries []*yaml.Node
	for _, name := range names {
		t := s.Tasks[name]
		if defaultTask, exists := defaultTasks[name]; exists && t == defaultTask {
			continue
		}
		if t.Timeout == "" {
			t.Timeout = "1h"
		}
		taskPairs := [][]*yaml.Node{
			field("enabled", "", t.Enabled),
			field("schedule", "Cron schedule expression", t.Schedule),
			field("retry_on_fail", "Retry failed tasks when enabled", t.RetryOnFail),
			field("retry_delay", "Delay between task retries", t.RetryDelay),
			field("timeout", "Maximum task run duration", t.Timeout),
		}
		taskEntries = append(taskEntries, field(name, "", mapping(taskPairs...))...)
	}

	if s.Timezone == "" {
		s.Timezone = "America/New_York"
	}
	if s.CatchUpWindow == "" {
		s.CatchUpWindow = "1h"
	}
	return mapping(
		field("timezone", "IANA time zone for scheduled tasks", s.Timezone),
		field("catch_up_window", "Run missed tasks within this window after startup", s.CatchUpWindow),
		field("tasks", "Built-in task schedules", &yaml.Node{Kind: yaml.MappingNode, Content: taskEntries}),
	)
}

// rateLimitNode builds the rate classes under limit.
func rateLimitNode(rl RateLimitConfig) *yaml.Node {
	rule := func(r RateLimitRule) *yaml.Node {
		return mapping(
			field("requests", "Requests allowed per window and client identity", r.Requests),
			field("window", "Window length in seconds", r.Window),
		)
	}
	return mapping(
		field("read", "Read (GET) endpoints", rule(rl.Read)),
		field("write", "Write (POST/PUT/DELETE) endpoints", rule(rl.Write)),
		field("health", "Health/status endpoints", rule(rl.Health)),
		field("strict", "Sensitive credential and restore actions", rule(rl.Strict)),
		field("auth_failures", "Failed bearer authentication limits", mapping(
			field("requests", "Failed authentications per IP", rl.AuthFailures.Requests),
			field("window", "Failure count window in seconds", rl.AuthFailures.Window),
			field("prefix_requests", "Failed comparisons against one stored token prefix", rl.AuthFailures.PrefixRequests),
			field("global_requests", "Failed authentication attempts server-wide", rl.AuthFailures.GlobalRequests),
		)),
		field("file_upload", "Authenticated file uploads per principal and client IP", rule(rl.FileUpload)),
		field("global_burst", "Absolute per-client ceiling across all endpoint types, per minute", rl.GlobalBurst),
	)
}

// field builds a key/value node pair for use inside mapping(). comment (if
// non-empty) is attached as a single-line HeadComment above the key, per
// AI.md PART 5 YAML comment style. value may be a Go scalar/slice (encoded
// via yaml.Node.Encode) or an already-built *yaml.Node (for nested mappings).
func field(key, comment string, value interface{}) []*yaml.Node {
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Value: key, HeadComment: comment}

	var valNode *yaml.Node
	if n, ok := value.(*yaml.Node); ok {
		valNode = n
	} else {
		valNode = &yaml.Node{}
		_ = valNode.Encode(value)
	}

	return []*yaml.Node{keyNode, valNode}
}

// mapping builds a YAML mapping node from field() pairs, in the given order.
func mapping(pairs ...[]*yaml.Node) *yaml.Node {
	content := make([]*yaml.Node, 0, len(pairs)*2)
	for _, p := range pairs {
		content = append(content, p...)
	}
	return &yaml.Node{Kind: yaml.MappingNode, Content: content}
}

func contactNode(c ContactConfig) *yaml.Node {
	role := func(value ContactRoleConfig) *yaml.Node {
		webhooks := make(map[string]string, len(value.Webhooks)+7)
		for transport, endpoint := range value.Webhooks {
			webhooks[transport] = endpoint
		}
		for _, transport := range []string{"telegram", "discord", "slack", "mattermost", "pushover", "gotify", "generic"} {
			if _, exists := webhooks[transport]; !exists {
				webhooks[transport] = ""
			}
		}
		return mapping(
			field("email", "Role recipient address", value.Email),
			field("webhooks", "Webhook URLs; signing secrets are stored in secrets.yml", webhooks),
		)
	}
	return mapping(
		field("admin", "Private fallback recipient", role(c.Admin)),
		field("security", "Public security-report recipient", role(c.Security)),
		field("abuse", "Abuse and DMCA report recipient", role(c.Abuse)),
		field("general", "Fallback for report delivery", role(c.General)),
		field("dpo", "Privacy contact shown publicly when configured", mapping(
			field("name", "Data protection officer name", c.DPO.Name),
			field("email", "Data protection officer email", c.DPO.Email),
		)),
	)
}

func antispamNode(c ContactAntispamConfig) *yaml.Node {
	return mapping(
		field("honeypot", "Filled honeypot submissions are silently discarded", c.Honeypot),
		field("min_fill_seconds", "Minimum form completion time", c.MinFillSeconds),
		field("max_age_seconds", "Form token lifetime", c.MaxAgeSeconds),
		field("per_ip", "Accepted submissions per IP per window", c.PerIP),
		field("per_email", "Accepted submissions per sender address per window", c.PerEmail),
		field("global", "Accepted submissions in total per window", c.Global),
		field("window", "Rate-limit window duration", c.Window),
		field("max_links", "Maximum allowed same-site links in free-text fields", c.MaxLinks),
		field("reject_markup", "Reject markup in plain-text fields", c.RejectMarkup),
		field("blocked_words", "Case-insensitive substrings rejected from report content", c.BlockedWords),
		field("blocked_email_domains", "Sender domains rejected by report validation", c.BlockedEmailDomains),
		field("strikes", "Rejections before temporarily banning the IP", c.Strikes),
		field("ban_hours", "IP ban duration after the strike limit", c.BanHours),
		field("review_min_seconds", "Minimum review step duration", c.ReviewMinSeconds),
		field("review_max_seconds", "Review token lifetime", c.ReviewMaxSeconds),
		field("duplicate_window_hours", "Duplicate report suppression window", c.DuplicateWindowHours),
	)
}

func privacyNode(p PrivacyConfig) *yaml.Node {
	return mapping(
		field("data", "Data handling policies", mapping(
			field("sold", "Whether this deployment sells user data", p.Data.Sold),
			field("stored_on_server", "Whether service data is stored on the server", p.Data.StoredOnServer),
			field("sharing", "Conditions for sharing data with third parties", p.Data.Sharing),
		)),
		field("retention", "Retention and user data controls", mapping(
			field("period", "Retention period shown to visitors", p.Retention.Period),
			field("export_available", "Whether users can export data", p.Retention.ExportEnabled),
			field("deletion_available", "Whether users can delete their account", p.Retention.DeletionEnabled),
		)),
		field("consent", "Visitor consent banner, policy version and button labels", mapping(
			field("show_until_acknowledged", "Show the banner until a valid consent cookie is acknowledged", p.Consent.ShowUntilAcknowledged),
			field("message", "Banner message when data is not sold", p.Consent.Message),
			field("message_if_sold", "Banner message when data may be sold", p.Consent.MessageIfSold),
			field("policy", "Consent policy link and version", mapping(
				field("text", "Policy link label", p.Consent.Policy.Text),
				field("url", "Policy link URL", p.Consent.Policy.URL),
				field("version", "Consent policy version recorded with account consent", p.Consent.Policy.Version),
			)),
			field("buttons", "Consent action labels", mapping(
				field("decline", "Decline button label", p.Consent.Buttons.Decline),
				field("accept", "Accept button label", p.Consent.Buttons.Accept),
			)),
			field("show_preferences", "Show a link to granular consent preferences", p.Consent.ShowPreferences),
			field("preferences_text", "Label for the granular consent preferences link", p.Consent.PreferencesText),
		)),
		field("cookies", "Cookie categories and their visitor-facing descriptions", p.Cookies),
		field("third_party", "Third-party services disclosed to visitors", p.ThirdParty),
	)
}
