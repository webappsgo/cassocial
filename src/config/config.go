package config

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	urlpath "path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/common/netutil"
	appPaths "github.com/webappsgo/cassocial/src/path"
	sslservice "github.com/webappsgo/cassocial/src/ssl"
	"gopkg.in/yaml.v3"
)

// Config represents the complete server configuration
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Tor      TorConfig      `yaml:"tor"`
	Limit    LimitConfig    `yaml:"limit"`
	Cluster  ClusterConfig  `yaml:"cluster"`
	Database DatabaseConfig `yaml:"-"`
	Logging  LoggingConfig  `yaml:"logging"`
	SSL      SSLConfig      `yaml:"ssl"`
	Email    EmailConfig    `yaml:"email"`

	// Cassocial-specific configuration
	Cassocial CassocialConfig `yaml:"cassocial"`
	Data      DataConfig      `yaml:"data"`
	Features  FeaturesConfig  `yaml:"features"`

	// RateLimit controls per-IP request throttling
	RateLimit RateLimitConfig `yaml:"-"`

	// Web is the frontend configuration (theme, CORS)
	Web WebConfig `yaml:"web"`
	CLI CLIConfig `yaml:"cli"`

	// Internal fields (not in YAML)
	ConfigDir string `yaml:"-"`
	DataDir   string `yaml:"-"`
	CacheDir  string `yaml:"-"`
	LogDir    string `yaml:"-"`
	BackupDir string `yaml:"-"`

	SecretsUnreadable bool `yaml:"-"`

	configSnapshot      []byte              `yaml:"-"`
	sharedSettingWriter SharedSettingWriter `yaml:"-"`
}

// SharedSettingWriter persists one shared setting to the cluster database and
// refreshes this node's generated cluster configuration.
type SharedSettingWriter interface {
	WriteSharedSetting(string, any) error
	SyncSharedSettings() error
}

// SetSharedSettingWriter attaches the cluster persistence boundary before the
// server starts accepting configuration changes.
func (cfg *Config) SetSharedSettingWriter(writer SharedSettingWriter) {
	if cfg != nil {
		cfg.sharedSettingWriter = writer
	}
}

// LimitConfig controls request-body size, concurrency, and HTTP timeouts.
type LimitConfig struct {
	MaxBodySize       string        `yaml:"max_body_size"`
	MaxActiveRequests *int          `yaml:"max_active_requests,omitempty"`
	ReadTimeout       string        `yaml:"read_timeout"`
	WriteTimeout      string        `yaml:"write_timeout"`
	IdleTimeout       string        `yaml:"idle_timeout"`
	Read              RateLimitRule `yaml:"read"`
	Write             RateLimitRule `yaml:"write"`
	Health            RateLimitRule `yaml:"health"`
	Strict            RateLimitRule `yaml:"strict"`
	AuthFailures      RateLimitRule `yaml:"auth_failures"`
	FileUpload        RateLimitRule `yaml:"file_upload"`
	GlobalBurst       int           `yaml:"global_burst"`
}

func (cfg LimitConfig) RateLimitSettings() RateLimitConfig {
	return RateLimitConfig{Read: cfg.Read, Write: cfg.Write, Health: cfg.Health, Strict: cfg.Strict,
		AuthFailures: cfg.AuthFailures, FileUpload: cfg.FileUpload, GlobalBurst: cfg.GlobalBurst}
}

func (cfg *LimitConfig) SetRateLimitSettings(settings RateLimitConfig) {
	cfg.Read, cfg.Write, cfg.Health, cfg.Strict = settings.Read, settings.Write, settings.Health, settings.Strict
	cfg.AuthFailures, cfg.FileUpload, cfg.GlobalBurst = settings.AuthFailures, settings.FileUpload, settings.GlobalBurst
}

// Clone returns an independent request-limit snapshot.
func (cfg LimitConfig) Clone() LimitConfig {
	clone := cfg
	if cfg.MaxActiveRequests != nil {
		active := *cfg.MaxActiveRequests
		clone.MaxActiveRequests = &active
	}
	return clone
}

func (cfg *LimitConfig) UnmarshalYAML(node *yaml.Node) error {
	type limitAlias LimitConfig
	decoded := limitAlias(*cfg)
	copyNode := *node
	copyNode.Content = make([]*yaml.Node, 0, len(node.Content))
	var activeNode *yaml.Node
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Value == "max_active_requests" {
			activeNode = value
			continue
		}
		copyNode.Content = append(copyNode.Content, key, value)
	}
	if err := copyNode.Decode(&decoded); err != nil {
		return err
	}
	*cfg = LimitConfig(decoded)
	if activeNode == nil || activeNode.Tag == "!!null" {
		return nil
	}
	var active int
	if err := activeNode.Decode(&active); err != nil {
		log.Printf("WARN: invalid limit.max_active_requests; using CPU-scaled default")
		return nil
	}
	cfg.MaxActiveRequests = &active
	return nil
}

func (cfg *LimitConfig) setDefaults() {
	if strings.TrimSpace(cfg.MaxBodySize) == "" {
		cfg.MaxBodySize = "10MB"
	}
	if strings.TrimSpace(cfg.ReadTimeout) == "" {
		cfg.ReadTimeout = "30s"
	}
	if strings.TrimSpace(cfg.WriteTimeout) == "" {
		cfg.WriteTimeout = "30s"
	}
	if strings.TrimSpace(cfg.IdleTimeout) == "" {
		cfg.IdleTimeout = "120s"
	}
}

// ActiveRequestsLimit returns the configured limit or the CPU-scaled default.
func (cfg LimitConfig) ActiveRequestsLimit() int {
	if cfg.MaxActiveRequests != nil && *cfg.MaxActiveRequests >= 1 && *cfg.MaxActiveRequests <= 65536 {
		return *cfg.MaxActiveRequests
	}
	return cpuScaledActiveRequestLimit(runtime.NumCPU())
}

func cpuScaledActiveRequestLimit(cpuCount int) int {
	limit := cpuCount * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

// BodySizeBytes returns the validated request-body limit in bytes.
func (cfg LimitConfig) BodySizeBytes() int64 {
	size, err := parseLimitSize(cfg.MaxBodySize)
	if err != nil || size <= 0 {
		size = 10 * 1024 * 1024
	}
	return size
}

func parseLimitSize(value string) (int64, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	units := []struct {
		suffix string
		factor int64
	}{
		{"GIB", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"MIB", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"KIB", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10},
		{"B", 1},
	}
	for _, unit := range units {
		if strings.HasSuffix(value, unit.suffix) {
			number := strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			parsed, err := strconv.ParseInt(number, 10, 64)
			if err != nil || parsed <= 0 || parsed > int64(^uint64(0)>>1)/unit.factor {
				return 0, fmt.Errorf("invalid size")
			}
			return parsed * unit.factor, nil
		}
	}
	return 0, fmt.Errorf("size requires a unit")
}

func (cfg *LimitConfig) normalize() {
	cfg.setDefaults()
	if _, err := parseLimitSize(cfg.MaxBodySize); err != nil {
		log.Printf("WARN: invalid limit.max_body_size; using default 10MB")
		cfg.MaxBodySize = "10MB"
	}
	for key, value := range map[string]*string{
		"limit.read_timeout":  &cfg.ReadTimeout,
		"limit.write_timeout": &cfg.WriteTimeout,
		"limit.idle_timeout":  &cfg.IdleTimeout,
	} {
		if duration, err := time.ParseDuration(*value); err != nil || duration <= 0 {
			defaultValue := map[string]string{
				"limit.read_timeout": "30s", "limit.write_timeout": "30s", "limit.idle_timeout": "120s",
			}[key]
			log.Printf("WARN: invalid %s; using default %s", key, defaultValue)
			*value = defaultValue
		}
	}
	if cfg.MaxActiveRequests != nil && (*cfg.MaxActiveRequests < 1 || *cfg.MaxActiveRequests > 65536) {
		log.Printf("WARN: invalid limit.max_active_requests; using CPU-scaled default")
		cfg.MaxActiveRequests = nil
	}
}

// ClusterConfig stores the node-local identity and shared cluster housekeeping
// settings. Cluster membership itself is derived from the primary database.
type ClusterConfig struct {
	NodeID      string `yaml:"node_id"`
	DisplayName string `yaml:"display_name"`
	PublicURL   string `yaml:"public_url"`
	PruneAfter  string `yaml:"prune_after"`
}

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

const defaultClusterPruneAfter = "1h"

func (cfg *Config) UnmarshalYAML(node *yaml.Node) error {
	type configAlias Config
	decoded := configAlias(*cfg)
	decoded.Server.Database = cfg.Database
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	var legacyDatabase *yaml.Node
	var canonicalDatabase *yaml.Node
	var legacyRateLimit *yaml.Node
	var canonicalLimit *yaml.Node
	root := node
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(root.Content); index += 2 {
			key, value := root.Content[index], root.Content[index+1]
			if key.Value == "database" {
				legacyDatabase = value
			}
			if key.Value == "rate_limit" {
				legacyRateLimit = value
			}
			if key.Value == "limit" {
				canonicalLimit = value
			}
			if key.Value == "server" && value.Kind == yaml.MappingNode {
				for serverIndex := 0; serverIndex+1 < len(value.Content); serverIndex += 2 {
					if value.Content[serverIndex].Value == "database" {
						canonicalDatabase = value.Content[serverIndex+1]
					}
				}
			}
		}
	}
	switch {
	case canonicalDatabase != nil:
		decoded.Database = decoded.Server.Database
	case legacyDatabase != nil:
		if err := legacyDatabase.Decode(&decoded.Database); err != nil {
			return err
		}
		decoded.Server.Database = decoded.Database
	default:
		decoded.Server.Database = decoded.Database
	}
	canonicalRateLimit := false
	if canonicalLimit != nil && canonicalLimit.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(canonicalLimit.Content); index += 2 {
			switch canonicalLimit.Content[index].Value {
			case "read", "write", "health", "strict", "auth_failures", "file_upload", "global_burst":
				canonicalRateLimit = true
			}
		}
	}
	if canonicalRateLimit {
		canonical := cfg.RateLimit
		if err := canonicalLimit.Decode(&canonical); err != nil {
			return err
		}
		decoded.RateLimit = canonical
		decoded.Limit.SetRateLimitSettings(canonical)
	} else if legacyRateLimit != nil {
		legacy := cfg.RateLimit
		if err := legacyRateLimit.Decode(&legacy); err != nil {
			return err
		}
		legacy.Auth = cfg.RateLimit.Auth
		decoded.RateLimit = legacy
		decoded.Limit.SetRateLimitSettings(legacy)
	}
	*cfg = Config(decoded)
	return nil
}

func (cfg Config) MarshalYAML() (any, error) {
	type configAlias Config
	encoded := configAlias(cfg)
	encoded.Server.Database = cfg.Database
	encoded.Limit.SetRateLimitSettings(cfg.RateLimit)
	return encoded, nil
}

type DataConfig struct {
	CVE   CVEDataConfig   `yaml:"cve"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

type FeaturesConfig struct {
	CustomDomains CustomDomainsConfig `yaml:"custom_domains"`
}

type CustomDomainsConfig struct {
	MaxDomainsPerUser int      `yaml:"max_domains_per_user"`
	MaxDomainsPerOrg  int      `yaml:"max_domains_per_org"`
	RequireSSL        bool     `yaml:"require_ssl"`
	AllowApex         bool     `yaml:"allow_apex"`
	AllowSubdomain    bool     `yaml:"allow_subdomain"`
	AllowWildcard     bool     `yaml:"allow_wildcard"`
	VerificationTTL   string   `yaml:"verification_ttl"`
	Reserved          []string `yaml:"reserved"`
	BlockedPatterns   []string `yaml:"blocked_patterns"`
	loaded            bool
}

func (cfg *CustomDomainsConfig) UnmarshalYAML(node *yaml.Node) error {
	type customDomainsAlias CustomDomainsConfig
	value := customDomainsAlias{
		MaxDomainsPerUser: 5,
		MaxDomainsPerOrg:  20,
		RequireSSL:        true,
		AllowApex:         true,
		AllowSubdomain:    true,
		VerificationTTL:   "24h",
		Reserved:          []string{"localhost", "*.local", "*.test", "*.example", "*.invalid"},
		BlockedPatterns:   []string{`.*\.(gov|mil|edu)$`},
		loaded:            true,
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = CustomDomainsConfig(value)
	return nil
}

func (cfg CustomDomainsConfig) Validate() error {
	if cfg.MaxDomainsPerUser < 0 || cfg.MaxDomainsPerOrg < 0 {
		return fmt.Errorf("custom domain limits cannot be negative")
	}
	if duration, err := time.ParseDuration(cfg.VerificationTTL); err != nil || duration <= 0 {
		return fmt.Errorf("features.custom_domains.verification_ttl must be a positive duration")
	}
	for _, pattern := range cfg.BlockedPatterns {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("features.custom_domains.blocked_patterns contains an invalid expression")
		}
	}
	return nil
}

func (cfg *CustomDomainsConfig) setDefaults() {
	if !cfg.loaded && cfg.MaxDomainsPerUser == 0 {
		cfg.MaxDomainsPerUser = 5
	}
	if !cfg.loaded && cfg.MaxDomainsPerOrg == 0 {
		cfg.MaxDomainsPerOrg = 20
	}
	if !cfg.loaded {
		cfg.RequireSSL = true
		cfg.AllowApex = true
		cfg.AllowSubdomain = true
		cfg.loaded = true
	}
	if cfg.VerificationTTL == "" {
		cfg.VerificationTTL = "24h"
	}
	if cfg.Reserved == nil {
		cfg.Reserved = []string{"localhost", "*.local", "*.test", "*.example", "*.invalid"}
	}
	if cfg.BlockedPatterns == nil {
		cfg.BlockedPatterns = []string{`.*\.(gov|mil|edu)$`}
	}
}

type CVEDataConfig struct {
	Source      string `yaml:"source"`
	FilterByCPE bool   `yaml:"filter_by_cpe"`
	APIKey      string `yaml:"api_key"`
}

type TrivyDataConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

type ServerConfig struct {
	Address              string             `yaml:"address"`
	Port                 int                `yaml:"port"`
	HTTPSPort            int                `yaml:"-"`
	PortPair             bool               `yaml:"-"`
	FQDN                 string             `yaml:"fqdn"` // Auto-detected from host, overridable via DOMAIN env var
	PublicOrigin         string             `yaml:"public_origin"`
	URLDetection         URLDetectionConfig `yaml:"url_detection"`
	Mode                 string             `yaml:"mode"` // production, development, or debug
	Debug                bool               `yaml:"debug"`
	Output               OutputConfig       `yaml:"output"`
	Token                string             `yaml:"token,omitempty"`
	OperatorToken        string             `yaml:"-"`
	TokenGenerated       bool               `yaml:"-"`
	OperatorTokenInvalid bool               `yaml:"-"`

	TrustedProxies TrustedProxiesConfig `yaml:"trusted_proxies"`
	SSL            ServerSSLConfig      `yaml:"ssl"`
	Cache          CacheConfig          `yaml:"cache"`
	Database       DatabaseConfig       `yaml:"database"`

	// AdminPath is the admin panel URL path segment (default: administration) - see PART 17
	AdminPath string `yaml:"admin_path"`
	// APIVersion is the API version prefix used in /api/{api_version}/ routes
	APIVersion string      `yaml:"api_version"`
	BaseURL    string      `yaml:"baseurl"`
	Users      UsersConfig `yaml:"users"`
	Auth       AuthConfig  `yaml:"auth"`

	Healthz       HealthzConfig       `yaml:"healthz"`
	Notifications NotificationsConfig `yaml:"notifications"`

	// Branding & SEO - see PART 16 for full details
	Branding    BrandingConfig    `yaml:"branding"`
	SEO         SEOConfig         `yaml:"seo"`
	Contact     ContactConfig     `yaml:"contact"`
	Pages       PagesConfig       `yaml:"pages"`
	Privacy     PrivacyConfig     `yaml:"privacy"`
	Compliance  ComplianceConfig  `yaml:"compliance"`
	Tracking    TrackingConfig    `yaml:"tracking"`
	Security    SecurityConfig    `yaml:"security"`
	Backup      BackupConfig      `yaml:"backup"`
	Restore     RestoreConfig     `yaml:"restore"`
	Maintenance MaintenanceConfig `yaml:"maintenance"`
	GeoIP       GeoIPConfig       `yaml:"geoip"`
	I2P         I2PConfig         `yaml:"i2p"`
	Update      UpdateConfig      `yaml:"update"`
	Scheduler   SchedulerConfig   `yaml:"scheduler"`

	// System user/group the server runs as
	User  string `yaml:"user"`
	Group string `yaml:"group"`

	// PIDFile enables writing a PID file on start
	PIDFile bool `yaml:"pidfile"`

	// Daemonize detaches from the terminal on start (default: false)
	Daemonize bool `yaml:"daemonize"`

	Admin AdminPanelConfig `yaml:"admin"`
	I18N  I18NConfig       `yaml:"i18n"`
}

type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

// OutputConfig controls optional terminal styling for server output.
type OutputConfig struct {
	Color interface{} `yaml:"color"`
	Emoji interface{} `yaml:"emoji"`
}

// GetAppModeString returns the user-facing mode label used by startup output.
func GetAppModeString(mode string, debugging bool) string {
	if mode == "" {
		mode = "production"
	}
	if debugging {
		return mode + " [debugging]"
	}
	return mode
}

func (s *ServerConfig) UnmarshalYAML(node *yaml.Node) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a mapping")
	}
	copyNode := *node
	copyNode.Content = make([]*yaml.Node, 0, len(node.Content))
	var portValue string
	portPresent := false
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Value == "port" {
			portPresent = true
			if value.Kind != yaml.ScalarNode {
				return fmt.Errorf("server.port must be a port or HTTP,HTTPS pair")
			}
			portValue = value.Value
			continue
		}
		copyNode.Content = append(copyNode.Content, key, value)
	}
	decoded := serverConfigAlias(*s)
	if err := copyNode.Decode(&decoded); err != nil {
		return err
	}
	if !portPresent {
		*s = ServerConfig(decoded)
		return nil
	}
	var err error
	decoded.Port, decoded.HTTPSPort, decoded.PortPair, err = ParseServerPorts(portValue)
	if err != nil {
		return err
	}
	*s = ServerConfig(decoded)
	return nil
}

// ParseServerPorts parses the single-port and HTTP,HTTPS forms accepted by
// server.port, PORT, and --port.
func ParseServerPorts(value string) (httpPort, httpsPort int, portPair bool, err error) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, false, fmt.Errorf("port must contain one port or an HTTP,HTTPS pair")
	}
	parsePort := func(value string) (int, error) {
		port, parseErr := strconv.Atoi(strings.TrimSpace(value))
		if parseErr != nil || port < 1 || port > 65535 {
			return 0, fmt.Errorf("port entries must be between 1 and 65535")
		}
		return port, nil
	}
	httpPort, err = parsePort(parts[0])
	if err != nil {
		return 0, 0, false, err
	}
	if len(parts) == 2 {
		httpsPort, err = parsePort(parts[1])
		if err != nil {
			return 0, 0, false, err
		}
		if httpPort == httpsPort {
			return 0, 0, false, fmt.Errorf("HTTP and HTTPS ports must be different")
		}
		portPair = true
	}
	return httpPort, httpsPort, portPair, nil
}

type serverConfigAlias ServerConfig

// UsersConfig controls Regular User accounts, distinct from Server Admins.
type UsersConfig struct {
	Enabled                bool               `yaml:"enabled"`
	Registration           RegistrationConfig `yaml:"registration"`
	Roles                  UserRolesConfig    `yaml:"roles"`
	UsernameBlocklistExtra []string           `yaml:"username_blocklist_extra"`
}

// UserRolesConfig controls available Regular User roles and the default assignment.
type UserRolesConfig struct {
	Available   []string            `yaml:"available"`
	Default     string              `yaml:"default"`
	Permissions map[string][]string `yaml:"permissions"`
}

// RegistrationConfig controls public account creation.
type RegistrationConfig struct {
	Mode                     string   `yaml:"mode"`
	RequireEmailVerification bool     `yaml:"require_email_verification"`
	AllowedDomains           []string `yaml:"allowed_domains"`
	BlockedDomains           []string `yaml:"blocked_domains"`
	InviteExpiration         string   `yaml:"invite_expiration"`
}

// AuthConfig holds identity providers shared by the regular-user and server-admin login flows.
type AuthConfig struct {
	PasswordResetTTL  string           `yaml:"password_reset_ttl"`
	PartialSessionTTL string           `yaml:"partial_session_ttl"`
	Require2FA        bool             `yaml:"require_2fa"`
	Allow2FA          bool             `yaml:"allow_2fa"`
	OIDC              OIDCFamilyConfig `yaml:"oidc"`
	LDAP              LDAPFamilyConfig `yaml:"ldap"`
	SAML              SAMLFamilyConfig `yaml:"saml"`
}

type OIDCFamilyConfig struct {
	Enabled   bool          `yaml:"enabled"`
	Providers OIDCProviders `yaml:"providers"`
}

type OIDCProviders []OIDCProvider

type OIDCProvider struct {
	Name                   string              `yaml:"name"`
	Enabled                bool                `yaml:"enabled"`
	DisplayName            string              `yaml:"display_name"`
	Issuer                 string              `yaml:"issuer"`
	ClientID               string              `yaml:"client_id"`
	ClientSecret           string              `yaml:"client_secret,omitempty"`
	Scopes                 []string            `yaml:"scopes"`
	AutoRegister           bool                `yaml:"auto_register"`
	ClaimsMapping          IdentityClaims      `yaml:"claims_mapping"`
	UsernameResolution     UsernameResolution  `yaml:"username_resolution"`
	AdminGroups            []string            `yaml:"admin_groups"`
	RoleMapping            map[string][]string `yaml:"role_mapping"`
	PKCE                   bool                `yaml:"pkce"`
	UseState               bool                `yaml:"use_state"`
	UseNonce               bool                `yaml:"use_nonce"`
	DiscoveryCacheTTL      string              `yaml:"discovery_cache_ttl"`
	ClockSkew              string              `yaml:"clock_skew"`
	TokenRefreshInterval   string              `yaml:"token_refresh_interval"`
	RPInitiatedLogout      bool                `yaml:"rp_initiated_logout"`
	BackchannelLogout      bool                `yaml:"backchannel_logout"`
	RevokeSessionsOnDelete bool                `yaml:"revoke_sessions_on_delete"`
}

type LDAPFamilyConfig struct {
	Enabled   bool          `yaml:"enabled"`
	Providers LDAPProviders `yaml:"providers"`
}

type LDAPProviders []LDAPProvider

type LDAPProvider struct {
	Name               string              `yaml:"name"`
	Enabled            bool                `yaml:"enabled"`
	DisplayName        string              `yaml:"display_name"`
	Server             string              `yaml:"server"`
	BindDN             string              `yaml:"bind_dn"`
	BindPassword       string              `yaml:"bind_password,omitempty"`
	BaseDN             string              `yaml:"base_dn"`
	UserFilter         string              `yaml:"user_filter"`
	AutoRegister       bool                `yaml:"auto_register"`
	Attributes         IdentityClaims      `yaml:"attributes"`
	UsernameResolution UsernameResolution  `yaml:"username_resolution"`
	AdminGroups        []string            `yaml:"admin_groups"`
	RoleMapping        map[string][]string `yaml:"role_mapping"`
	TLSMode            string              `yaml:"tls_mode"`
	TLSVerify          bool                `yaml:"tls_verify"`
	ConnectTimeout     string              `yaml:"connect_timeout"`
	RequestTimeout     string              `yaml:"request_timeout"`
	Pool               LDAPPoolConfig      `yaml:"pool"`
	FailoverServers    []string            `yaml:"failover_servers"`
	FollowReferrals    bool                `yaml:"follow_referrals"`
	PageSize           int                 `yaml:"page_size"`
	NestedGroups       bool                `yaml:"nested_groups"`
	BindFailureBackoff string              `yaml:"bind_failure_backoff"`
}

type LDAPPoolConfig struct {
	MaxConns  int  `yaml:"max_conns"`
	MaxIdle   int  `yaml:"max_idle"`
	Reconnect bool `yaml:"reconnect"`
}

type SAMLFamilyConfig struct {
	Enabled   bool          `yaml:"enabled"`
	Providers SAMLProviders `yaml:"providers"`
}

type SAMLProviders []SAMLProvider

type SAMLProvider struct {
	Name                   string              `yaml:"name"`
	Enabled                bool                `yaml:"enabled"`
	DisplayName            string              `yaml:"display_name"`
	IDPMetadataURL         string              `yaml:"idp_metadata_url"`
	IDPMetadataXML         string              `yaml:"idp_metadata_xml,omitempty"`
	SPEntityID             string              `yaml:"sp_entity_id"`
	ACSURL                 string              `yaml:"acs_url"`
	SignRequests           bool                `yaml:"sign_requests"`
	ClockSkew              string              `yaml:"clock_skew"`
	AutoRegister           bool                `yaml:"auto_register"`
	AttributeMapping       IdentityClaims      `yaml:"attribute_mapping"`
	UsernameResolution     UsernameResolution  `yaml:"username_resolution"`
	AdminGroups            []string            `yaml:"admin_groups"`
	RoleMapping            map[string][]string `yaml:"role_mapping"`
	NameIDFormat           string              `yaml:"nameid_format"`
	AutoGenerateCert       bool                `yaml:"auto_generate_cert"`
	SPCertPath             string              `yaml:"sp_cert_path"`
	SPKeyPath              string              `yaml:"sp_key_path"`
	SPCertificatePEM       string              `yaml:"sp_certificate_pem,omitempty"`
	SPCertificatePEMNext   string              `yaml:"sp_certificate_pem_next,omitempty"`
	SPPromoteAt            string              `yaml:"sp_promote_at,omitempty"`
	SPPrivateKeyPEM        string              `yaml:"sp_private_key_pem,omitempty"`
	SPPrivateKeyPEMNext    string              `yaml:"sp_private_key_pem_next,omitempty"`
	RevokeSessionsOnDelete bool                `yaml:"revoke_sessions_on_delete"`
	CertExpiryDays         int                 `yaml:"cert_expiry_days"`
	SLOEnabled             bool                `yaml:"slo_enabled"`
	IDPSLOURL              string              `yaml:"idp_slo_url"`
	AllowIDPInitiated      bool                `yaml:"allow_idp_initiated"`
}

type IdentityClaims struct {
	Username   string `yaml:"username"`
	Email      string `yaml:"email"`
	Name       string `yaml:"name"`
	Groups     string `yaml:"groups"`
	ExternalID string `yaml:"external_id"`
}

type UsernameResolution struct {
	Mode                    string `yaml:"mode"`
	AllowCustomOnFirstLogin bool   `yaml:"allow_custom_on_first_login"`
}

func (providers *OIDCProviders) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("OIDC providers must be a list")
	}
	merged := append(OIDCProviders(nil), (*providers)...)
	indexes := make(map[string]int, len(merged))
	for index, provider := range merged {
		indexes[provider.Name] = index
	}
	for _, entry := range node.Content {
		var identity struct {
			Name string `yaml:"name"`
		}
		if err := entry.Decode(&identity); err != nil {
			return err
		}
		base := defaultOIDCProvider()
		if index, exists := indexes[identity.Name]; exists {
			base = merged[index]
		}
		provider, err := decodeOIDCProvider(entry, base)
		if err != nil {
			return err
		}
		if index, exists := indexes[provider.Name]; exists {
			merged[index] = provider
		} else {
			indexes[provider.Name] = len(merged)
			merged = append(merged, provider)
		}
	}
	*providers = merged
	return nil
}

func decodeOIDCProvider(node *yaml.Node, base OIDCProvider) (OIDCProvider, error) {
	type plain OIDCProvider
	value := plain(base)
	if err := node.Decode(&value); err != nil {
		return OIDCProvider{}, err
	}
	return OIDCProvider(value), nil
}

func defaultOIDCProvider() OIDCProvider {
	return OIDCProvider{
		Enabled: true, Scopes: []string{"openid", "profile", "email"}, AutoRegister: false,
		ClaimsMapping:      IdentityClaims{Username: "preferred_username", Email: "email", Name: "name", Groups: "groups"},
		UsernameResolution: UsernameResolution{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true},
		PKCE:               true, UseState: true, UseNonce: true, DiscoveryCacheTTL: "1h", ClockSkew: "2m",
		TokenRefreshInterval: "15m", RPInitiatedLogout: true, RevokeSessionsOnDelete: true,
	}
}

func (providers *LDAPProviders) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("LDAP providers must be a list")
	}
	merged := append(LDAPProviders(nil), (*providers)...)
	indexes := make(map[string]int, len(merged))
	for index, provider := range merged {
		indexes[provider.Name] = index
	}
	for _, entry := range node.Content {
		var identity struct {
			Name string `yaml:"name"`
		}
		if err := entry.Decode(&identity); err != nil {
			return err
		}
		base := defaultLDAPProvider()
		if index, exists := indexes[identity.Name]; exists {
			base = merged[index]
		}
		provider, err := decodeLDAPProvider(entry, base)
		if err != nil {
			return err
		}
		if index, exists := indexes[provider.Name]; exists {
			merged[index] = provider
		} else {
			indexes[provider.Name] = len(merged)
			merged = append(merged, provider)
		}
	}
	*providers = merged
	return nil
}

func decodeLDAPProvider(node *yaml.Node, base LDAPProvider) (LDAPProvider, error) {
	type plain LDAPProvider
	value := plain(base)
	if err := node.Decode(&value); err != nil {
		return LDAPProvider{}, err
	}
	return LDAPProvider(value), nil
}

func defaultLDAPProvider() LDAPProvider {
	return LDAPProvider{
		Enabled: true, AutoRegister: false,
		Attributes:         IdentityClaims{Username: "uid", Email: "mail", Name: "cn", Groups: "memberOf"},
		UsernameResolution: UsernameResolution{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true},
		TLSMode:            "starttls", TLSVerify: true, ConnectTimeout: "5s", RequestTimeout: "10s",
		Pool: LDAPPoolConfig{MaxConns: 10, MaxIdle: 5, Reconnect: true}, PageSize: 500,
		BindFailureBackoff: "30s",
	}
}

func (providers *SAMLProviders) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("SAML providers must be a list")
	}
	result := make(SAMLProviders, 0, len(node.Content))
	for _, entry := range node.Content {
		provider := defaultSAMLProvider()
		type plain SAMLProvider
		value := plain(provider)
		if err := entry.Decode(&value); err != nil {
			return err
		}
		result = append(result, SAMLProvider(value))
	}
	*providers = result
	return nil
}

func defaultSAMLProvider() SAMLProvider {
	return SAMLProvider{
		Enabled: true, SignRequests: true, ClockSkew: "2m", AutoRegister: false,
		AttributeMapping:   IdentityClaims{Username: "urn:oid:0.9.2342.19200300.100.1.1", Email: "urn:oid:0.9.2342.19200300.100.1.3", Name: "urn:oid:2.16.840.1.113730.3.1.241", Groups: "groups"},
		UsernameResolution: UsernameResolution{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true},
		NameIDFormat:       "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", AutoGenerateCert: true,
		CertExpiryDays: 3650, SLOEnabled: true, RevokeSessionsOnDelete: true,
	}
}

// ComplianceConfig selects standards that require stricter data protections.
type ComplianceConfig struct {
	GDPR     bool `yaml:"gdpr"`
	CCPA     bool `yaml:"ccpa"`
	HIPAA    bool `yaml:"hipaa"`
	SOC2     bool `yaml:"soc2"`
	PCIDSS   bool `yaml:"pci_dss"`
	ISO27001 bool `yaml:"iso27001"`
	FedRAMP  bool `yaml:"fedramp"`
	LGPD     bool `yaml:"lgpd"`
	PIPEDA   bool `yaml:"pipeda"`
	APPI     bool `yaml:"appi"`
	PDPA     bool `yaml:"pdpa"`
}

// Enabled reports whether any compliance standard is configured.
func (cfg ComplianceConfig) Enabled() bool {
	return cfg.GDPR || cfg.CCPA || cfg.HIPAA || cfg.SOC2 || cfg.PCIDSS || cfg.ISO27001 || cfg.FedRAMP || cfg.LGPD || cfg.PIPEDA || cfg.APPI || cfg.PDPA
}

type BackupConfig struct {
	Retention  BackupRetentionConfig  `yaml:"retention"`
	Encryption BackupEncryptionConfig `yaml:"encryption"`
}

type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig     `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig      `yaml:"notify"`
}

type MaintenanceSelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

type MaintenanceNotifyConfig struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size"`
}

type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxFileSize     string `yaml:"max_file_size"`
	MaxRatio        int    `yaml:"max_ratio"`
}

type BackupEncryptionConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Password string `yaml:"-"`
}

// TrustedProxiesConfig controls which immediate peers may supply proxy headers.
type TrustedProxiesConfig struct {
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
}

// NotificationsConfig controls in-app and email notification delivery.
type NotificationsConfig struct {
	WebUI WebUINotificationsConfig `yaml:"webui"`
	Email EmailNotificationsConfig `yaml:"email"`
}

// WebUINotificationsConfig controls the visible placement and lifetime of toasts.
type WebUINotificationsConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

// EmailNotificationsConfig holds the SMTP relay and sender settings.
type EmailNotificationsConfig struct {
	SMTP   SMTPConfig      `yaml:"smtp"`
	From   SMTPFromConfig  `yaml:"from"`
	Events map[string]bool `yaml:"events"`
}

// SMTPConfig contains the canonical SMTP transport settings.
type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	TLS      string `yaml:"tls"`
}

// SMTPFromConfig contains the message sender identity.
type SMTPFromConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// I18NConfig controls the default and available interface languages.
type I18NConfig struct {
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

func (c *I18NConfig) Validate() error {
	if c.DefaultLanguage == "" {
		c.DefaultLanguage = "en"
	}
	c.DefaultLanguage = strings.ToLower(strings.TrimSpace(c.DefaultLanguage))
	registered := commonI18n.Languages()
	byCode := make(map[string]commonI18n.Language, len(registered))
	for _, language := range registered {
		byCode[language.Code] = language
	}
	if len(c.AvailableLanguages) == 0 {
		c.AvailableLanguages = commonI18n.LanguageCodes()
	}
	selected := make(map[string]bool, len(c.AvailableLanguages))
	for _, code := range c.AvailableLanguages {
		code = strings.ToLower(strings.TrimSpace(code))
		if _, exists := byCode[code]; !exists {
			return fmt.Errorf("server.i18n.available_languages contains unsupported language %q", code)
		}
		if selected[code] {
			return fmt.Errorf("server.i18n.available_languages contains duplicate language %q", code)
		}
		selected[code] = true
	}
	for _, language := range registered {
		if language.Required && !selected[language.Code] {
			return fmt.Errorf("server.i18n.available_languages must include required language %q", language.Code)
		}
	}
	if _, exists := byCode[c.DefaultLanguage]; !exists || !selected[c.DefaultLanguage] {
		return fmt.Errorf("server.i18n.default_language must be available in server.i18n.available_languages")
	}
	ordered := make([]string, 0, len(selected))
	for _, language := range registered {
		if selected[language.Code] {
			ordered = append(ordered, language.Code)
		}
	}
	c.AvailableLanguages = ordered
	return nil
}

// HealthzConfig configures the /server/healthz endpoint family.
type HealthzConfig struct {
	Root HealthzRootConfig `yaml:"root"`
}

// HealthzRootConfig controls the optional /healthz root compatibility alias.
type HealthzRootConfig struct {
	// Enabled mounts /healthz to the SAME handler as /server/healthz (never redirect)
	Enabled bool `yaml:"enabled"`
}

// BrandingConfig holds site branding shown in the UI and page metadata.
type BrandingConfig struct {
	Title       string                `yaml:"title"`
	Tagline     LocalizedText         `yaml:"tagline"`
	Description LocalizedText         `yaml:"description"`
	Content     BrandingContentConfig `yaml:"content"`
}

// LocalizedText preserves YAML map order for the specified final fallback.
type LocalizedText struct {
	Scalar string
	Values map[string]string
	Order  []string
}

func (text *LocalizedText) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!str" && node.Tag != "!!null" {
			return fmt.Errorf("branding text must be a string or language map")
		}
		text.Scalar = node.Value
		text.Values = nil
		text.Order = nil
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("branding text must be a string or language map")
	}
	text.Scalar = ""
	text.Values = make(map[string]string, len(node.Content)/2)
	text.Order = make([]string, 0, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		language, value := node.Content[index], node.Content[index+1]
		if language.Kind != yaml.ScalarNode || language.Tag != "!!str" || value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			return fmt.Errorf("branding language maps must contain string keys and values")
		}
		code := strings.ToLower(strings.TrimSpace(language.Value))
		if _, exists := text.Values[code]; !exists {
			text.Order = append(text.Order, code)
		}
		text.Values[code] = value.Value
	}
	return nil
}

func (text LocalizedText) MarshalYAML() (any, error) {
	if text.Values == nil {
		return text.Scalar, nil
	}
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	seen := make(map[string]bool, len(text.Values))
	for _, language := range text.Order {
		value, exists := text.Values[language]
		if !exists || seen[language] {
			continue
		}
		seen[language] = true
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: language}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	for language, value := range text.Values {
		if seen[language] {
			continue
		}
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: language}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	return node, nil
}

// Validate removes unsupported language entries from localized branding text.
func (c *BrandingConfig) Validate(languages I18NConfig) error {
	available := make(map[string]bool, len(languages.AvailableLanguages))
	for _, language := range languages.AvailableLanguages {
		available[language] = true
	}
	for key, value := range map[string]*LocalizedText{"tagline": &c.Tagline, "description": &c.Description} {
		if value.Values == nil {
			continue
		}
		unknown := make([]string, 0)
		for language := range value.Values {
			if !available[language] {
				unknown = append(unknown, language)
				delete(value.Values, language)
				order := value.Order[:0]
				for _, code := range value.Order {
					if code != language {
						order = append(order, code)
					}
				}
				value.Order = order
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			log.Printf("WARN: ignoring unsupported server.branding.%s language keys: %s", key, strings.Join(unknown, ", "))
		}
		if len(value.Values) == 0 {
			value.Values = nil
			value.Order = nil
		}
	}
	return nil
}

type SecurityConfig struct {
	EncryptionKey        []byte                `yaml:"encryption_key"`
	EncryptionKeyVersion int                   `yaml:"encryption_key_version"`
	Password             PasswordPolicyConfig  `yaml:"password"`
	MFA                  MFAConfig             `yaml:"mfa"`
	AccountLockout       AccountLockoutConfig  `yaml:"account_lockout"`
	IPBlock              IPBlockConfig         `yaml:"ip_block"`
	Reports              SecurityReportsConfig `yaml:"reports"`
	Allowlist            []IPAllowlistEntry    `yaml:"allowlist"`
	Blocklists           BlocklistConfig       `yaml:"blocklists"`
}

// IPBlockConfig controls automatic network blocking and escalation.
type IPBlockConfig struct {
	Enabled       bool   `yaml:"enabled"`
	Escalation    bool   `yaml:"escalation"`
	FirstDuration string `yaml:"first_duration"`
	MaxDuration   string `yaml:"max_duration"`
}

func (settings *IPBlockConfig) Normalize() error {
	if settings.FirstDuration == "" {
		settings.FirstDuration = "1h"
	}
	if settings.MaxDuration == "" {
		settings.MaxDuration = "168h"
	}
	first, firstErr := time.ParseDuration(settings.FirstDuration)
	maximum, maximumErr := time.ParseDuration(settings.MaxDuration)
	if firstErr != nil || first <= 0 {
		return fmt.Errorf("security.ip_block.first_duration must be a positive duration")
	}
	if maximumErr != nil || maximum <= 0 || maximum < first {
		return fmt.Errorf("security.ip_block.max_duration must be a positive duration at least as long as first_duration")
	}
	return nil
}

type AccountLockoutConfig struct {
	SoftLockAttempts      int    `yaml:"soft_lock_attempts"`
	SoftLockWindow        string `yaml:"soft_lock_window"`
	SoftLockDuration      string `yaml:"soft_lock_duration"`
	HardLockAttempts      int    `yaml:"hard_lock_attempts"`
	HardLockWindow        string `yaml:"hard_lock_window"`
	HardLockDuration      string `yaml:"hard_lock_duration"`
	PermanentLockAttempts int    `yaml:"permanent_lock_attempts"`
	PermanentLockWindow   string `yaml:"permanent_lock_window"`
}

func (settings *AccountLockoutConfig) Normalize() error {
	defaults := AccountLockoutConfig{
		SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m",
		HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h",
		PermanentLockAttempts: 15, PermanentLockWindow: "24h",
	}
	if settings.SoftLockAttempts == 0 {
		settings.SoftLockAttempts = defaults.SoftLockAttempts
	}
	if settings.SoftLockWindow == "" {
		settings.SoftLockWindow = defaults.SoftLockWindow
	}
	if settings.SoftLockDuration == "" {
		settings.SoftLockDuration = defaults.SoftLockDuration
	}
	if settings.HardLockAttempts == 0 {
		settings.HardLockAttempts = defaults.HardLockAttempts
	}
	if settings.HardLockWindow == "" {
		settings.HardLockWindow = defaults.HardLockWindow
	}
	if settings.HardLockDuration == "" {
		settings.HardLockDuration = defaults.HardLockDuration
	}
	if settings.PermanentLockAttempts == 0 {
		settings.PermanentLockAttempts = defaults.PermanentLockAttempts
	}
	if settings.PermanentLockWindow == "" {
		settings.PermanentLockWindow = defaults.PermanentLockWindow
	}
	if settings.SoftLockAttempts < 1 || settings.HardLockAttempts <= settings.SoftLockAttempts || settings.PermanentLockAttempts <= settings.HardLockAttempts {
		return fmt.Errorf("security.account_lockout attempt thresholds must be positive and strictly increasing")
	}
	for key, value := range map[string]string{
		"soft_lock_window": settings.SoftLockWindow, "soft_lock_duration": settings.SoftLockDuration,
		"hard_lock_window": settings.HardLockWindow, "hard_lock_duration": settings.HardLockDuration,
		"permanent_lock_window": settings.PermanentLockWindow,
	} {
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 {
			return fmt.Errorf("security.account_lockout.%s must be a positive duration", key)
		}
	}
	return nil
}

// MFAConfig defines the MFA methods allowed for account enrollment.
type MFAConfig struct {
	Enabled bool     `yaml:"enabled"`
	Methods []string `yaml:"methods"`
}

func (policy *MFAConfig) Normalize() error {
	if policy.Methods == nil {
		policy.Methods = []string{"totp", "passkey"}
	}
	if len(policy.Methods) == 0 {
		return fmt.Errorf("server.security.mfa.methods must include totp or passkey")
	}
	seen := make(map[string]bool, len(policy.Methods))
	for _, method := range policy.Methods {
		if method != "totp" && method != "passkey" {
			return fmt.Errorf("server.security.mfa.methods contains unsupported method %q", method)
		}
		if seen[method] {
			return fmt.Errorf("server.security.mfa.methods contains duplicate method %q", method)
		}
		seen[method] = true
	}
	return nil
}

// PasswordPolicyConfig defines credential strength and renewal requirements.
type PasswordPolicyConfig struct {
	MinLength      int  `yaml:"min_length"`
	RequireUpper   bool `yaml:"require_uppercase"`
	RequireLower   bool `yaml:"require_lowercase"`
	RequireNumber  bool `yaml:"require_number"`
	RequireSpecial bool `yaml:"require_special"`
	MaxAgeDays     int  `yaml:"max_age_days"`
	HistoryCount   int  `yaml:"history_count"`
}

func (policy *PasswordPolicyConfig) Normalize(compliance ComplianceConfig) error {
	if policy.MinLength == 0 {
		policy.MinLength = 8
	}
	if policy.MinLength < 1 {
		return fmt.Errorf("server.security.password.min_length must be at least 1")
	}
	if policy.MaxAgeDays < 0 || policy.HistoryCount < 0 {
		return fmt.Errorf("server.security.password max_age_days and history_count must be zero or greater")
	}
	if compliance.HIPAA || compliance.SOC2 || compliance.PCIDSS {
		if policy.MinLength < 12 {
			policy.MinLength = 12
		}
		policy.RequireUpper = true
		policy.RequireNumber = true
		policy.RequireSpecial = true
		if policy.MaxAgeDays == 0 || policy.MaxAgeDays > 90 {
			policy.MaxAgeDays = 90
		}
		if policy.HistoryCount < 12 {
			policy.HistoryCount = 12
		}
	}
	return nil
}

type BlocklistConfig struct {
	Enabled       bool                    `yaml:"enabled"`
	AutoUpdate    bool                    `yaml:"auto_update"`
	ExtraSources  []BlocklistSourceConfig `yaml:"extra_sources"`
	Action        string                  `yaml:"action"`
	RejectMessage string                  `yaml:"reject_message"`
	LogBlocked    bool                    `yaml:"log_blocked"`
}

type BlocklistSourceConfig struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	URL     string `yaml:"url"`
	Enabled *bool  `yaml:"enabled"`
}

// IPAllowlistEntry identifies a trusted address or network that bypasses network blocking.
type IPAllowlistEntry struct {
	CIDR        string `yaml:"cidr"`
	Description string `yaml:"description"`
}

// IsIPAllowlisted checks the configured trusted network list.
func (cfg SecurityConfig) IsIPAllowlisted(value string) bool {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, entry := range cfg.Allowlist {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.CIDR)); err == nil {
			minimumBits := 8
			if prefix.Addr().Is6() {
				minimumBits = 16
			}
			if prefix.Bits() >= minimumBits && prefix.Masked().Contains(address) {
				return true
			}
		}
		if exact, err := netip.ParseAddr(strings.TrimSpace(entry.CIDR)); err == nil && exact.Unmap() == address {
			return true
		}
	}
	return false
}

// GeoIPConfig controls local GeoIP datasets and country-based risk filtering.
type GeoIPConfig struct {
	DenyCountries  []string            `yaml:"deny_countries"`
	AllowCountries []string            `yaml:"allow_countries"`
	Presets        map[string][]string `yaml:"presets"`
}

type I2PConfig struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	Expose           bool   `yaml:"expose" json:"expose"`
	Binary           string `yaml:"binary" json:"binary"`
	SAMAddress       string `yaml:"sam_address" json:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port" json:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length" json:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length" json:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity" json:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity" json:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type" json:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
}

// CLIConfig controls public distribution of operator-provisioned CLI binaries.
type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

// CLIBinaryDownloadConfig controls the release directory and download access.
type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

// UpdateConfig controls the server release channel and scheduled update policy.
type UpdateConfig struct {
	CLIMinVersion   string `yaml:"cli_min_version"`
	AgentMinVersion string `yaml:"agent_min_version"`
	Branch          string `yaml:"branch"`
	AutoInstall     bool   `yaml:"auto_install"`
	DeferDays       int    `yaml:"defer_days"`
}

// TorConfig controls which Tor service information is public.
type TorConfig struct {
	Enabled             bool   `yaml:"enabled"`
	Binary              string `yaml:"binary"`
	Expose              bool   `yaml:"expose"`
	ContactEmail        string `yaml:"contact_email"`
	UseNetwork          bool   `yaml:"use_network"`
	AllowUserPreference bool   `yaml:"allow_user_preference"`
}

func DefaultI2PConfig() I2PConfig {
	return I2PConfig{SAMAddress: "127.0.0.1:7656", VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300}
}

func (c I2PConfig) Validate() error {
	if c.VirtualPort < 1 || c.VirtualPort > 65535 {
		return fmt.Errorf("server.i2p.virtual_port must be between 1 and 65535")
	}
	if c.InboundLength < 0 || c.InboundLength > 7 || c.OutboundLength < 0 || c.OutboundLength > 7 {
		return fmt.Errorf("server.i2p tunnel lengths must be between 0 and 7")
	}
	if c.InboundQuantity < 1 || c.InboundQuantity > 16 || c.OutboundQuantity < 1 || c.OutboundQuantity > 16 {
		return fmt.Errorf("server.i2p tunnel quantities must be between 1 and 16")
	}
	if c.SignatureType != 0 && c.SignatureType != 7 {
		return fmt.Errorf("server.i2p.signature_type must be 0 or 7")
	}
	if c.BootstrapTimeout < 30 || c.BootstrapTimeout > 600 {
		return fmt.Errorf("server.i2p.bootstrap_timeout must be between 30 and 600 seconds")
	}
	if strings.TrimSpace(c.SAMAddress) == "" {
		return fmt.Errorf("server.i2p.sam_address is required")
	}
	host, portValue, err := net.SplitHostPort(strings.TrimSpace(c.SAMAddress))
	port, portErr := strconv.Atoi(portValue)
	if err != nil || strings.TrimSpace(host) == "" || portErr != nil || port < 1 || port > 65535 {
		return fmt.Errorf("server.i2p.sam_address must be a valid host:port")
	}
	return nil
}

var statConfigFn = os.Stat

func isApplicationContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	for _, marker := range []string{"/run/systemd/system", "/run/openrc"} {
		if _, err := statConfigFn(marker); err == nil {
			return false
		}
	}
	for _, file := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := statConfigFn(file); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	if parent, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm")); err == nil {
		switch strings.TrimSpace(string(parent)) {
		case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", "cassocial":
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := string(data)
		return strings.Contains(content, "docker") || strings.Contains(content, "kubepods") || strings.Contains(content, "lxc")
	}
	return false
}

type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

type BrandingContentConfig struct {
	Header  PageContentConfig `yaml:"header"`
	About   PageContentConfig `yaml:"about"`
	Privacy PageContentConfig `yaml:"privacy"`
	Terms   PageContentConfig `yaml:"terms"`
	Footer  PageContentConfig `yaml:"footer"`
}

// PageContentConfig contains optional operator-authored, optionally localized page content.
type PageContentConfig struct {
	Format string `yaml:"format"`
	Body   any    `yaml:"body"`
}

// UnmarshalYAML accepts legacy scalar page content as Markdown while supporting format/body entries.
func (c *PageContentConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		c.Format = "md"
		c.Body = node.Value
		return nil
	}
	type pageContentAlias PageContentConfig
	var decoded pageContentAlias
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*c = PageContentConfig(decoded)
	return nil
}

// FooterContentConfig remains an alias for callers that name the footer setting directly.
type FooterContentConfig = PageContentConfig

type ContactConfig struct {
	Admin    ContactRoleConfig `yaml:"admin"`
	Security ContactRoleConfig `yaml:"security"`
	Abuse    ContactRoleConfig `yaml:"abuse"`
	General  ContactRoleConfig `yaml:"general"`
	DPO      DPOContactConfig  `yaml:"dpo"`
}
type ContactRoleConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
	Secrets  map[string]string `yaml:"-"`
}
type DPOContactConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}
type PagesConfig struct {
	Contact PublicContactConfig `yaml:"contact"`
	Help    HelpPageConfig      `yaml:"help"`
}

// TrackingConfig describes the configured analytics provider.
type TrackingConfig struct {
	Type string `yaml:"type"`
	ID   string `yaml:"id"`
	URL  string `yaml:"url"`
}
type HelpPageConfig struct {
	Content string `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

type PublicContactConfig struct {
	Enabled          bool                  `yaml:"enabled"`
	Captcha          string                `yaml:"captcha"`
	CaptchaSiteKey   string                `yaml:"captcha_site_key"`
	CaptchaSecretKey string                `yaml:"-"`
	Antispam         ContactAntispamConfig `yaml:"antispam"`
	SuccessMessage   string                `yaml:"success_message"`
}
type ContactAntispamConfig struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}
type PrivacyConfig struct {
	Data       PrivacyDataConfig       `yaml:"data" json:"data"`
	Retention  PrivacyRetentionConfig  `yaml:"retention" json:"retention"`
	Consent    PrivacyConsentConfig    `yaml:"consent" json:"consent"`
	Cookies    PrivacyCookieConfig     `yaml:"cookies" json:"cookies"`
	ThirdParty PrivacyThirdPartyConfig `yaml:"third_party" json:"third_party"`
}
type PrivacyConsentConfig struct {
	ShowUntilAcknowledged bool                  `yaml:"show_until_acknowledged" json:"show_until_acknowledged"`
	Message               string                `yaml:"message" json:"message"`
	MessageIfSold         string                `yaml:"message_if_sold" json:"message_if_sold"`
	Policy                PrivacyConsentPolicy  `yaml:"policy" json:"policy"`
	Buttons               PrivacyConsentButtons `yaml:"buttons" json:"buttons"`
	ShowPreferences       bool                  `yaml:"show_preferences" json:"show_preferences"`
	PreferencesText       string                `yaml:"preferences_text" json:"preferences_text"`
}
type PrivacyConsentPolicy struct {
	Text    string `yaml:"text" json:"text"`
	URL     string `yaml:"url" json:"url"`
	Version string `yaml:"version" json:"version"`
}
type PrivacyConsentButtons struct {
	Decline string `yaml:"decline" json:"decline"`
	Accept  string `yaml:"accept" json:"accept"`
}
type PrivacySharingConfig struct {
	Condition string `yaml:"condition" json:"condition"`
	When      string `yaml:"when" json:"when"`
	Data      string `yaml:"data" json:"data"`
}
type PrivacyDataConfig struct {
	Sold           bool                   `yaml:"sold" json:"sold"`
	StoredOnServer bool                   `yaml:"stored_on_server" json:"stored_on_server"`
	Sharing        []PrivacySharingConfig `yaml:"sharing" json:"sharing"`
}
type PrivacyRetentionConfig struct {
	Period          string `yaml:"period" json:"period"`
	ExportEnabled   bool   `yaml:"export_available" json:"export_available"`
	DeletionEnabled bool   `yaml:"deletion_available" json:"deletion_available"`
}
type PrivacyCookieConfig struct {
	PreferencesEnabled bool `yaml:"preferences_enabled" json:"preferences_enabled"`
	AnalyticsEnabled   bool `yaml:"analytics_enabled" json:"analytics_enabled"`
}
type PrivacyThirdPartyConfig struct {
	Services []PrivacyServiceConfig `yaml:"services" json:"services"`
}
type PrivacyServiceConfig struct {
	Name      string `yaml:"name" json:"name"`
	Purpose   string `yaml:"purpose" json:"purpose"`
	DataSent  string `yaml:"data_sent" json:"data_sent"`
	PolicyURL string `yaml:"policy_url" json:"policy_url"`
}

// SEOConfig holds search-engine metadata.
type SEOConfig struct {
	Keywords []string `yaml:"keywords"`
}

// AdminPanelConfig holds admin-panel settings that live in server.yml.
// Username, password, and token are stored in the database (admins table),
// never in this config file.
type AdminPanelConfig struct {
	Email string `yaml:"email"`
}

// SchedulerConfig controls the built-in background task scheduler.
type SchedulerConfig struct {
	Timezone      string                         `yaml:"timezone"`
	CatchUpWindow string                         `yaml:"catch_up_window"`
	Tasks         map[string]SchedulerTaskConfig `yaml:"tasks"`
}

// SchedulerTaskConfig configures a single scheduled task.
type SchedulerTaskConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Schedule    string `yaml:"schedule"`
	RetryOnFail bool   `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

// RateLimitConfig controls always-on request throttling by client identity.
type RateLimitConfig struct {
	Read         RateLimitRule `yaml:"read" json:"read"`
	Write        RateLimitRule `yaml:"write" json:"write"`
	Health       RateLimitRule `yaml:"health" json:"health"`
	Strict       RateLimitRule `yaml:"strict" json:"strict"`
	AuthFailures RateLimitRule `yaml:"auth_failures" json:"auth_failures"`
	FileUpload   RateLimitRule `yaml:"file_upload" json:"file_upload"`
	// GlobalBurst is the absolute per-client ceiling across all endpoint types (per minute).
	GlobalBurst int                 `yaml:"global_burst" json:"global_burst"`
	Auth        RateLimitAuthConfig `yaml:"auth" json:"auth"`
}

// RateLimitRule is a requests-per-window throttle.
type RateLimitRule struct {
	Requests       int `yaml:"requests" json:"requests"`
	PrefixRequests int `yaml:"prefix_requests,omitempty" json:"prefix_requests,omitempty"`
	GlobalRequests int `yaml:"global_requests,omitempty" json:"global_requests,omitempty"`
	// Window is measured in seconds.
	Window int `yaml:"window" json:"window"`
}

func (limits RateLimitConfig) Validate() error {
	if limits.GlobalBurst < 1 || limits.GlobalBurst > 1000000 {
		return fmt.Errorf("limit.global_burst must be between 1 and 1000000")
	}
	for name, rule := range map[string]RateLimitRule{
		"read": limits.Read, "write": limits.Write, "health": limits.Health,
		"strict": limits.Strict, "auth_failures": limits.AuthFailures,
		"file_upload": limits.FileUpload,
	} {
		if rule.Requests < 1 || rule.Requests > 1000000 || rule.Window < 1 || rule.Window > 86400 {
			return fmt.Errorf("limit.%s requests and window must be within supported positive limits", name)
		}
	}
	if limits.AuthFailures.PrefixRequests < 1 || limits.AuthFailures.PrefixRequests > 1000000 || limits.AuthFailures.GlobalRequests < 1 || limits.AuthFailures.GlobalRequests > 1000000 {
		return fmt.Errorf("limit.auth_failures prefix_requests and global_requests must be between 1 and 1000000")
	}
	return nil
}

// RateLimitAuthConfig holds stricter limits for authentication endpoints,
// applied independently of the general limits above.
type RateLimitAuthConfig struct {
	Login         RateLimitRule `yaml:"login" json:"login"`
	PasswordReset RateLimitRule `yaml:"password_reset" json:"password_reset"`
	Registration  RateLimitRule `yaml:"registration" json:"registration"`
}

// WebConfig is the frontend configuration.
type WebConfig struct {
	UI            WebUIConfig        `yaml:"ui"`
	LLMS          LLMSConfig         `yaml:"llms"`
	CORS          string             `yaml:"cors"`
	CSRF          WebCSRFConfig      `yaml:"csrf"`
	Security      WebSecurityConfig  `yaml:"security"`
	Reports       WebReportsConfig   `yaml:"reports"`
	CSP           WebCSPConfig       `yaml:"csp"`
	HSTS          WebHSTSConfig      `yaml:"hsts"`
	Headers       WebHeadersConfig   `yaml:"headers"`
	Announcements AnnouncementConfig `yaml:"announcements" json:"announcements"`
}

// LLMSConfig controls optional sections appended to the generated AI discovery document.
type LLMSConfig struct {
	IncludeEndpoints bool                `yaml:"include_endpoints"`
	IncludeSchemas   bool                `yaml:"include_schemas"`
	CustomSections   []LLMSCustomSection `yaml:"custom_sections"`
}

// LLMSCustomSection is an operator-authored Markdown section in llms.txt.
type LLMSCustomSection struct {
	Title   string `yaml:"title"`
	Content string `yaml:"content"`
}

type WebReportsConfig struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

type WebCSPConfig struct {
	Enabled           bool    `yaml:"enabled"`
	ReportsEnabled    bool    `yaml:"reports_enabled"`
	ReportsSampleRate float64 `yaml:"reports_sample_rate"`
}

type WebHSTSConfig struct {
	Enabled       bool `yaml:"enabled"`
	MaxAgeSeconds int  `yaml:"max_age_seconds"`
}

type WebHeadersConfig struct {
	NEL WebNELConfig `yaml:"nel"`
}

type WebNELConfig struct {
	SampleRate float64 `yaml:"sample_rate"`
}

type AnnouncementConfig struct {
	Enabled  bool                  `yaml:"enabled" json:"enabled"`
	Messages []AnnouncementMessage `yaml:"messages" json:"messages"`
}

type AnnouncementMessage struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Title       string `yaml:"title" json:"title"`
	Message     string `yaml:"message" json:"message"`
	Start       string `yaml:"start" json:"start"`
	End         string `yaml:"end" json:"end"`
	Dismissible bool   `yaml:"dismissible" json:"dismissible"`
}

var announcementIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (c AnnouncementConfig) Validate() error {
	if len(c.Messages) > 20 {
		return fmt.Errorf("web.announcements.messages cannot contain more than 20 entries")
	}
	seen := make(map[string]struct{}, len(c.Messages))
	for i, message := range c.Messages {
		id := strings.TrimSpace(message.ID)
		if id != message.ID || !announcementIDPattern.MatchString(id) {
			return fmt.Errorf("web.announcements.messages[%d].id has an invalid format", i)
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("web.announcements.messages contains duplicate id %q", id)
		}
		seen[id] = struct{}{}
		if message.Type != "warning" && message.Type != "info" && message.Type != "error" && message.Type != "success" {
			return fmt.Errorf("web.announcements.messages[%d].type is invalid", i)
		}
		start, err := time.Parse(time.RFC3339, message.Start)
		if err != nil || !strings.HasSuffix(message.Start, "Z") {
			return fmt.Errorf("web.announcements.messages[%d].start must be ISO 8601", i)
		}
		end, err := time.Parse(time.RFC3339, message.End)
		if err != nil || !strings.HasSuffix(message.End, "Z") || !end.After(start) {
			return fmt.Errorf("web.announcements.messages[%d].end must be ISO 8601 and after start", i)
		}
		if strings.TrimSpace(message.Title) == "" || len(message.Title) > 160 || strings.TrimSpace(message.Message) == "" || len(message.Message) > 2000 {
			return fmt.Errorf("web.announcements.messages[%d] requires a title of at most 160 characters and a message of at most 2000 characters", i)
		}
	}
	return nil
}

// WebSecurityConfig contains RFC 9116 disclosure contacts, key targets, and policy text.
type WebSecurityConfig struct {
	ReportURL  string   `yaml:"report_url"`
	Keyservers []string `yaml:"keyservers"`
	Policy     string   `yaml:"policy,omitempty"`
}

func (c *WebSecurityConfig) Validate() error {
	if len(c.Policy) > 65536 {
		return fmt.Errorf("web.security.policy must not exceed 65536 bytes")
	}
	if !utf8.ValidString(c.Policy) {
		return fmt.Errorf("web.security.policy must be valid UTF-8")
	}
	seen := make(map[string]struct{}, len(c.Keyservers))
	for i, host := range c.Keyservers {
		host = strings.ToLower(strings.TrimSpace(host))
		if !validBareHostname(host) {
			return fmt.Errorf("web.security.keyservers[%d] must be a bare host name", i)
		}
		if _, exists := seen[host]; exists {
			return fmt.Errorf("web.security.keyservers contains duplicate host %q", host)
		}
		seen[host] = struct{}{}
		c.Keyservers[i] = host
	}
	if c.ReportURL != "" {
		parsed, err := url.Parse(c.ReportURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("web.security.report_url must be an absolute HTTPS URL")
		}
	}
	return nil
}

func validBareHostname(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			switch {
			case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
			default:
				return false
			}
		}
	}
	return true
}

// WebCSRFConfig controls CSRF protection for cookie-authenticated frontend routes.
type WebCSRFConfig struct {
	Enabled     bool     `yaml:"enabled"`
	TokenLength int      `yaml:"token_length"`
	CookieName  string   `yaml:"cookie_name"`
	HeaderName  string   `yaml:"header_name"`
	Secure      string   `yaml:"secure"`
	ExemptPaths []string `yaml:"exempt_paths"`
}

// WebUIConfig holds frontend UI preferences.
type WebUIConfig struct {
	Theme  string `yaml:"theme"`  // dark, light, or auto
	Accent string `yaml:"accent"` // optional #RRGGBB brand accent
}

type DatabaseConfig struct {
	Driver       string `yaml:"driver"` // sqlite, libsql, postgres, mysql, mssql
	URL          string `yaml:"url"`    // connection string (overrides host/port/name/user/password when set)
	SecretURL    string `yaml:"-" json:"-"`
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	Name         string `yaml:"name"`
	User         string `yaml:"user"`
	Password     string `yaml:"password"`
	Token        string `yaml:"-" json:"-"`
	SSLMode      string `yaml:"ssl_mode"`
	MaxConns     int    `yaml:"max_connections"`
	MaxIdleConns int    `yaml:"max_idle_connections"`
}

type CacheConfig struct {
	Type          string   `yaml:"type"`
	URL           string   `yaml:"url"`
	SecretURL     string   `yaml:"-" json:"-"`
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password"`
	DB            int      `yaml:"db"`
	TLS           bool     `yaml:"tls"`
	TLSSkipVerify bool     `yaml:"tls_skip_verify"`
	TLSCA         string   `yaml:"tls_ca"`
	TLSCert       string   `yaml:"tls_cert"`
	TLSKey        string   `yaml:"tls_key"`
	PoolSize      int      `yaml:"pool_size"`
	MinIdle       int      `yaml:"min_idle"`
	Timeout       string   `yaml:"timeout"`
	Prefix        string   `yaml:"prefix"`
	TTL           string   `yaml:"ttl"`
	Cluster       bool     `yaml:"cluster"`
	ClusterNodes  []string `yaml:"cluster_nodes"`
}

func (c CacheConfig) ConnectionString() string {
	if c.SecretURL != "" {
		return c.SecretURL
	}
	return c.URL
}

func (c *CacheConfig) Validate() error {
	if c.Type == "" {
		c.Type = "memory"
	}
	connectionString := c.ConnectionString()
	tlsModeSet := false
	if connectionString != "" {
		parsed, err := url.Parse(connectionString)
		if err != nil {
			return fmt.Errorf("server.cache.url must be a valid Valkey or Redis URL")
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme == "unix" {
			if !filepath.IsAbs(parsed.Path) {
				return fmt.Errorf("server.cache.url Unix socket path must be absolute")
			}
			if parsed.Host != "" {
				return fmt.Errorf("server.cache.url Unix socket must not include a host")
			}
			c.Type = "valkey"
			c.TLS = false
			tlsModeSet = true
			if database := parsed.Query().Get("db"); database != "" {
				index, parseErr := strconv.Atoi(database)
				if parseErr != nil || index < 0 {
					return fmt.Errorf("server.cache.url db option must be zero or greater")
				}
				c.DB = index
			}
		} else {
			if parsed.Host == "" {
				return fmt.Errorf("server.cache.url must be a valid Valkey or Redis URL")
			}
			switch scheme {
			case "redis", "rediss":
				c.Type = "redis"
				c.TLS = scheme == "rediss"
				tlsModeSet = true
			case "valkey", "valkeys":
				c.Type = "valkey"
				c.TLS = scheme == "valkeys"
				tlsModeSet = true
			default:
				return fmt.Errorf("server.cache.url must use redis, rediss, valkey, valkeys, or unix")
			}
		}
		if value := parsed.Query().Get("tls"); value != "" {
			mode, parseErr := ParseBool(value, false)
			if parseErr != nil {
				return fmt.Errorf("server.cache.url tls option must be true or false")
			}
			c.TLS = mode
			tlsModeSet = true
		}
		if scheme == "unix" && c.TLS {
			return fmt.Errorf("server.cache.tls cannot be enabled for a Unix socket")
		}
		ignored := make([]string, 0, 5)
		for key, value := range map[string]string{"host": c.Host, "username": c.Username} {
			if value != "" {
				ignored = append(ignored, key)
			}
		}
		if scheme != "unix" && c.Port != 0 && c.Port != 6379 {
			ignored = append(ignored, "port")
		}
		if c.DB != 0 {
			ignored = append(ignored, "db")
		}
		if c.Password != "" {
			ignored = append(ignored, "password")
		}
		if len(ignored) != 0 {
			sort.Strings(ignored)
			log.Printf("WARN: server.cache.url overrides server.cache.%s", strings.Join(ignored, ", server.cache."))
		}
	}
	if c.TLSCA != "" {
		if tlsModeSet && !c.TLS {
			return fmt.Errorf("server.cache.tls_ca cannot be used when the connection explicitly disables TLS")
		}
		c.TLS = true
		c.TLSSkipVerify = false
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("server.cache.tls_cert and server.cache.tls_key must be set together")
	}
	if c.TLSCert != "" {
		if tlsModeSet && !c.TLS {
			return fmt.Errorf("server.cache client certificates cannot be used when the connection explicitly disables TLS")
		}
		c.TLS = true
	}
	switch strings.ToLower(c.Type) {
	case "none", "memory", "redis", "valkey":
		c.Type = strings.ToLower(c.Type)
	default:
		return fmt.Errorf("server.cache.type must be none, memory, redis, or valkey")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("server.cache.port must be between 1 and 65535")
	}
	if c.DB < 0 {
		return fmt.Errorf("server.cache.db must be zero or greater")
	}
	if c.PoolSize < 1 || c.PoolSize > 10000 || c.MinIdle < 0 || c.MinIdle > c.PoolSize {
		return fmt.Errorf("server.cache pool_size and min_idle are outside their supported range")
	}
	for key, value := range map[string]string{"timeout": c.Timeout, "ttl": c.TTL} {
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 {
			return fmt.Errorf("server.cache.%s must be a positive duration", key)
		}
	}
	if c.Type == "redis" || c.Type == "valkey" {
		if connectionString == "" && c.Host == "" && (!c.Cluster || len(c.ClusterNodes) == 0) {
			return fmt.Errorf("server.cache.host or server.cache.url is required for an external cache")
		}
	} else if c.Cluster {
		return fmt.Errorf("server.cache.cluster requires redis or valkey")
	}
	if c.Cluster && len(c.ClusterNodes) == 0 && connectionString == "" {
		return fmt.Errorf("server.cache.cluster_nodes is required for cache cluster mode")
	}
	return nil
}

// ConnectionString returns the configured URL when present, otherwise the
// database name/path used by file and driver based connections.
func (d DatabaseConfig) ConnectionString() string {
	if d.SecretURL != "" {
		return d.SecretURL
	}
	if d.URL != "" {
		return d.URL
	}
	if d.Host != "" {
		switch strings.ToLower(d.Driver) {
		case "sqlite":
			return d.Host
		case "pgx", "postgres":
			return postgresConnectionString(d)
		case "mysql":
			return mysqlConnectionString(d)
		case "mssql", "sqlserver":
			return sqlServerConnectionString(d)
		}
	}
	return d.Name
}

func sqlServerConnectionString(database DatabaseConfig) string {
	port := database.Port
	if port == 0 {
		port = 1433
	}
	host := strings.Trim(database.Host, "[]")
	address := net.JoinHostPort(host, strconv.Itoa(port))
	query := url.Values{"database": {database.Name}}
	switch strings.ToLower(strings.TrimSpace(database.SSLMode)) {
	case "", "disable":
		query.Set("encrypt", "false")
	case "prefer", "require":
		query.Set("encrypt", "true")
		query.Set("TrustServerCertificate", "true")
	case "verify-full", "verify-ca":
		query.Set("encrypt", "true")
		query.Set("TrustServerCertificate", "false")
	}
	connection := &url.URL{Scheme: "sqlserver", Host: address, RawQuery: query.Encode()}
	if database.User != "" {
		connection.User = url.UserPassword(database.User, database.Password)
	} else if database.Password != "" {
		connection.User = url.UserPassword("", database.Password)
	}
	return connection.String()
}

func parseSQLServerNative(value string) (map[string]string, error) {
	fields := make(map[string]string)
	for index := 0; index < len(value); {
		for index < len(value) && (value[index] == ';' || unicode.IsSpace(rune(value[index]))) {
			index++
		}
		if index == len(value) {
			break
		}
		keyStart := index
		for index < len(value) && value[index] != '=' && value[index] != ';' {
			index++
		}
		if index == len(value) || value[index] != '=' {
			return nil, fmt.Errorf("invalid SQL Server connection string")
		}
		key := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value[keyStart:index])), " "))
		index++
		for index < len(value) && unicode.IsSpace(rune(value[index])) {
			index++
		}
		valueStart := index
		var fieldValue strings.Builder
		if index < len(value) && value[index] == '{' {
			index++
			closed := false
			for index < len(value) {
				if value[index] == '}' {
					if index+1 < len(value) && value[index+1] == '}' {
						fieldValue.WriteByte('}')
						index += 2
						continue
					}
					index++
					closed = true
					break
				}
				fieldValue.WriteByte(value[index])
				index++
			}
			if !closed {
				return nil, fmt.Errorf("invalid SQL Server connection string")
			}
			for index < len(value) && unicode.IsSpace(rune(value[index])) {
				index++
			}
			if index < len(value) && value[index] != ';' {
				return nil, fmt.Errorf("invalid SQL Server connection string")
			}
		} else {
			for index < len(value) && value[index] != ';' {
				index++
			}
			fieldValue.WriteString(strings.TrimSpace(value[valueStart:index]))
		}
		if key == "" {
			return nil, fmt.Errorf("invalid SQL Server connection string")
		}
		fields[key] = fieldValue.String()
	}
	return fields, nil
}

func valueField(fields map[string]string, names ...string) string {
	for _, name := range names {
		if value, ok := fields[name]; ok {
			return value
		}
	}
	return ""
}

func applySQLServerConnection(config *DatabaseConfig, value string) bool {
	lowerValue := strings.ToLower(value)
	if strings.HasPrefix(lowerValue, "sqlserver://") || strings.HasPrefix(lowerValue, "mssql://") {
		config.Driver = "mssql"
	}
	parsed, err := url.Parse(value)
	if err == nil {
		switch strings.ToLower(parsed.Scheme) {
		case "sqlserver", "mssql":
			config.Driver = "mssql"
			config.Host = parsed.Hostname()
			if port, parseErr := strconv.Atoi(parsed.Port()); parseErr == nil {
				config.Port = port
			} else {
				config.Port = 1433
			}
			config.Name = queryValueCaseInsensitive(parsed.Query(), "database")
			if config.Name == "" {
				config.Name = strings.TrimPrefix(parsed.Path, "/")
			}
			if parsed.User != nil {
				config.User = parsed.User.Username()
				config.Password, _ = parsed.User.Password()
			}
			config.SSLMode = sqlServerSSLMode(queryValueCaseInsensitive(parsed.Query(), "encrypt"), queryValueCaseInsensitive(parsed.Query(), "trustservercertificate"))
			return true
		}
	}
	if !looksLikeSQLServerNative(value) {
		return false
	}
	fields, err := parseSQLServerNative(value)
	if err != nil {
		config.Driver = "mssql"
		return false
	}
	host := valueField(fields, "server", "data source", "address", "addr", "network address")
	if host == "" {
		config.Driver = "mssql"
		return false
	}
	config.Driver = "mssql"
	config.Port = 1433
	config.Host = host
	if comma := strings.LastIndex(host, ","); comma > 0 {
		if port, parseErr := strconv.Atoi(host[comma+1:]); parseErr == nil {
			config.Host = host[:comma]
			config.Port = port
		}
	}
	config.Name = valueField(fields, "database", "initial catalog")
	config.User = valueField(fields, "user id", "uid", "user")
	config.Password = valueField(fields, "password", "pwd")
	config.SSLMode = sqlServerSSLMode(valueField(fields, "encrypt"), valueField(fields, "trustservercertificate"))
	return true
}

func looksLikeSQLServerNative(value string) bool {
	return regexp.MustCompile(`(?i)^\s*(?:server|data source|address|addr|network address)\s*=`).MatchString(value)
}

func queryValueCaseInsensitive(values url.Values, key string) string {
	for name, entries := range values {
		if strings.EqualFold(name, key) && len(entries) != 0 {
			return entries[0]
		}
	}
	return ""
}

func sqlServerSSLMode(encrypt, trustServerCertificate string) string {
	if encrypt == "" {
		return ""
	}
	enabled, err := ParseBool(encrypt, false)
	if err != nil {
		return ""
	}
	if !enabled {
		return "disable"
	}
	trust, err := ParseBool(trustServerCertificate, true)
	if err == nil && !trust {
		return "verify-full"
	}
	return "require"
}

func postgresConnectionString(database DatabaseConfig) string {
	host := database.Host
	query := url.Values{}
	if strings.HasPrefix(host, "unix://") {
		parsed, err := url.Parse(host)
		if err == nil && parsed.Path != "" {
			query.Set("host", parsed.Path)
			host = "localhost"
		}
	}
	if database.SSLMode != "" {
		query.Set("sslmode", database.SSLMode)
	}
	address := host
	if database.Port > 0 && host != "localhost" {
		address = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(database.Port))
	} else if database.Port > 0 {
		address = net.JoinHostPort(host, strconv.Itoa(database.Port))
	}
	connection := &url.URL{Scheme: "postgres", Host: address, Path: "/" + database.Name}
	if database.User != "" {
		connection.User = url.UserPassword(database.User, database.Password)
	} else if database.Password != "" {
		connection.User = url.UserPassword("", database.Password)
	}
	connection.RawQuery = query.Encode()
	return connection.String()
}

func mysqlConnectionString(database DatabaseConfig) string {
	connection := mysql.NewConfig()
	connection.User = database.User
	connection.Passwd = database.Password
	connection.DBName = database.Name
	connection.Net = "tcp"
	connection.Addr = database.Host
	if strings.HasPrefix(database.Host, "unix://") {
		parsed, err := url.Parse(database.Host)
		if err == nil && parsed.Path != "" {
			connection.Net = "unix"
			connection.Addr = parsed.Path
		}
	} else if database.Port > 0 {
		connection.Addr = net.JoinHostPort(strings.Trim(database.Host, "[]"), strconv.Itoa(database.Port))
	}
	return connection.FormatDSN()
}

type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // text, json
}

type SSLConfig struct {
	Enabled     bool   `yaml:"enabled"`
	CertFile    string `yaml:"cert_file"`
	KeyFile     string `yaml:"key_file"`
	LetsEncrypt bool   `yaml:"letsencrypt"`
	Domain      string `yaml:"domain"`
}

type ServerSSLConfig struct {
	Enabled     bool              `yaml:"enabled"`
	CertFile    string            `yaml:"cert"`
	KeyFile     string            `yaml:"key"`
	MinVersion  string            `yaml:"min_version"`
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
	Domains     []string          `yaml:"domains"`
}

type LetsEncryptConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Email          string            `yaml:"email"`
	Challenge      string            `yaml:"challenge"`
	Staging        bool              `yaml:"staging"`
	DNSProvider    string            `yaml:"dns_provider"`
	DNSCredentials map[string]string `yaml:"dns_credentials"`
	ValidatedAt    *time.Time        `yaml:"-"`
}

type EmailConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// FromName is the sender display name (default: app title)
	FromName string `yaml:"from_name"`
	From     string `yaml:"from"`
	// TLS enables/disables SMTP transport security; derived from TLSMode
	// (false only when TLSMode is "none")
	TLS bool `yaml:"tls"`
	// TLSMode is the SMTP transport security mode: auto, starttls, tls, none
	TLSMode string `yaml:"tls_mode"`
}

// CassocialConfig contains Cassocial-specific settings
type CassocialConfig struct {
	SiteName           string `yaml:"site_name"`
	SiteDescription    string `yaml:"site_description"`
	MaxProfilesPerUser int    `yaml:"max_profiles_per_user"`
	MaxLinksPerProfile int    `yaml:"max_links_per_profile"`
}

// getEUID is the function used to obtain the effective UID. It defaults to
// os.Geteuid() and can be overridden in tests to simulate non-root environments.
var getEUID = os.Geteuid

// writeFileFn is used for non-atomic configuration auxiliaries and is overridable in tests.
var writeFileFn = os.WriteFile

var replaceConfigFileFn = replaceConfigDropIn

// Load loads configuration from file, environment variables, and CLI flags
func Load(configDir, dataDir, logDir string) (*Config, error) {
	backupDir := ""
	if dataDir != "" {
		backupDir = filepath.Join(dataDir, "backup")
	}
	return LoadWithDirectories(configDir, dataDir, "", logDir, backupDir)
}

// ResolveDirectories resolves filesystem overrides without creating or
// changing any files. Privileged command paths use it before dropping root.
func ResolveDirectories(configDir, dataDir, cacheDir, logDir, backupDir string) (*Config, error) {
	var err error
	configDir, dataDir, cacheDir, logDir, backupDir, err = resolveDirectoryOverrides(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	cfg.ConfigDir = determineConfigDir(configDir)
	cfg.DataDir = determineDataDir(dataDir)
	cfg.CacheDir = determineCacheDir(cacheDir)
	cfg.LogDir = determineLogDir(logDir)
	cfg.BackupDir = backupDir
	if cfg.BackupDir == "" {
		systemDir := appPaths.GetBackupDir()
		if _, statErr := os.Stat(filepath.Dir(filepath.Dir(systemDir))); statErr == nil {
			cfg.BackupDir = systemDir
		} else if getEUID() == 0 {
			cfg.BackupDir = filepath.Join(cfg.DataDir, "backup")
		} else {
			homeDir, homeErr := os.UserHomeDir()
			if homeErr != nil || homeDir == "" {
				homeDir = "."
			}
			cfg.BackupDir = filepath.Join(homeDir, ".local", "share", "Backups", appPaths.InternalOrg(), appPaths.InternalName())
		}
	}
	return cfg, nil
}

func resolveDirectoryOverrides(configDir, dataDir, cacheDir, logDir, backupDir string) (string, string, string, string, string, error) {
	var err error
	for _, item := range []struct {
		value *string
		name  string
	}{
		{&configDir, "CONFIG_DIR"}, {&dataDir, "DATA_DIR"}, {&cacheDir, "CACHE_DIR"}, {&logDir, "LOG_DIR"}, {&backupDir, "BACKUP_DIR"},
	} {
		if *item.value, err = directoryOverride(*item.value, item.name); err != nil {
			return "", "", "", "", "", fmt.Errorf("invalid %s directory: %w", strings.ToLower(strings.TrimSuffix(item.name, "_DIR")), err)
		}
	}
	return configDir, dataDir, cacheDir, logDir, backupDir, nil
}

// LoadWithDirectories loads configuration using explicit filesystem overrides
// for every server directory. Empty values use the environment or platform
// defaults.
func LoadWithDirectories(configDir, dataDir, cacheDir, logDir, backupDir string) (*Config, error) {
	var err error
	configuredOperatorToken := ""
	configDir, dataDir, cacheDir, logDir, backupDir, err = resolveDirectoryOverrides(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	cfg.ConfigDir = determineConfigDir(configDir)
	cfg.DataDir = determineDataDir(dataDir)
	cfg.CacheDir = determineCacheDir(cacheDir)
	cfg.LogDir = determineLogDir(logDir)
	cfg.BackupDir = determineBackupDir(backupDir, cfg.DataDir)
	legacySSLConfig := false
	secretsPath := filepath.Join(cfg.ConfigDir, "secrets.yml")
	// Ensure directories exist
	if err := cfg.ensureDirectories(); err != nil {
		return nil, fmt.Errorf("failed to create directories: %w", err)
	}
	if err := enforcePrivatePaths(cfg); err != nil {
		return nil, fmt.Errorf("enforce private paths: %w", err)
	}
	if line, unreadable, checkErr := secretsParseFailureLine(secretsPath); checkErr != nil {
		return nil, checkErr
	} else if unreadable {
		cfg.SecretsUnreadable = true
		log.Printf("ERROR: secrets file %s is unparseable at line %d; secrets are unavailable", secretsPath, line)
	}
	if err := migrateLegacyConfigDropIns(cfg.ConfigDir); err != nil {
		return nil, fmt.Errorf("migrate legacy config drop-ins: %w", err)
	}

	// Migrate legacy server.yaml to server.yml if present
	configFile := filepath.Join(cfg.ConfigDir, "server.yml")
	legacyConfigFile := filepath.Join(cfg.ConfigDir, "server.yaml")
	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		if _, legacyErr := os.Stat(legacyConfigFile); legacyErr == nil {
			if err := os.Rename(legacyConfigFile, configFile); err != nil {
				return nil, fmt.Errorf("failed to migrate server.yaml to server.yml: %w", err)
			}
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(configFile); err == nil && info.Mode().Perm() != 0600 {
			if err := os.Chmod(configFile, 0600); err != nil {
				return nil, fmt.Errorf("protect config file %s: %w", configFile, err)
			}
		}
	}

	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	_, configStatErr := os.Stat(configFile)
	firstRun := os.IsNotExist(configStatErr)
	if configStatErr != nil && !firstRun {
		return nil, fmt.Errorf("inspect configuration file %s: %w", configFile, configStatErr)
	}
	if firstRun {
		if err := cfg.seedInitOnlyEnvironment(); err != nil {
			return nil, err
		}
	}

	// Load from file if exists, overriding the defaults.
	if _, err := os.Stat(configFile); err == nil {
		if err := loadFromFile(configFile, cfg); err != nil {
			log.Printf("WARN: configuration file could not be parsed; restoring defaults")
			if err := resetConfigDefaults(cfg); err != nil {
				return nil, fmt.Errorf("restore default configuration: %w", err)
			}
			loadDropInConfigs(cfg.ConfigDir, cfg)
			cfg.configSnapshot, err = cfg.MarshalCommented()
			if err != nil {
				return nil, fmt.Errorf("snapshot loaded configuration: %w", err)
			}
		} else {
			loadDropInConfigs(cfg.ConfigDir, cfg)
			cfg.configSnapshot, err = cfg.MarshalCommented()
			if err != nil {
				return nil, fmt.Errorf("snapshot loaded configuration: %w", err)
			}
			legacySSLConfig = cfg.SSL.Enabled || cfg.SSL.CertFile != "" || cfg.SSL.KeyFile != "" || cfg.SSL.LetsEncrypt || cfg.SSL.Domain != ""
			if legacySSLConfig {
				if !cfg.Server.SSL.Enabled {
					cfg.Server.SSL.Enabled = cfg.SSL.Enabled
				}
				if cfg.Server.SSL.CertFile == "" {
					cfg.Server.SSL.CertFile = cfg.SSL.CertFile
				}
				if cfg.Server.SSL.KeyFile == "" {
					cfg.Server.SSL.KeyFile = cfg.SSL.KeyFile
				}
				if len(cfg.Server.SSL.Domains) == 0 && cfg.SSL.Domain != "" {
					cfg.Server.SSL.Domains = []string{cfg.SSL.Domain}
				}
				cfg.Server.SSL.LetsEncrypt.Enabled = cfg.Server.SSL.LetsEncrypt.Enabled || cfg.SSL.LetsEncrypt
				cfg.SSL = SSLConfig{}
			}
			if !cfg.SecretsUnreadable && hasAuthProviderSecrets(cfg.Server.Auth) {
				if err := cfg.persistAuthProviderSecrets(false); err != nil {
					return nil, fmt.Errorf("migrate external identity secrets: %w", err)
				}
			}
			if !cfg.SecretsUnreadable {
				configuredOperatorToken = cfg.Server.Token
				migrateOperatorToken := configuredOperatorToken != ""
				cfg.Server.Token = ""
				if migrateOperatorToken {
					cfg.Server.OperatorToken, cfg.Server.TokenGenerated, err = loadOrCreateOperatorToken(cfg.ConfigDir, cfg.LogDir, configuredOperatorToken)
					if err != nil {
						return nil, err
					}
					if err := cfg.WriteConfigPath([]string{"server", "token"}, nil, true); err != nil {
						return nil, fmt.Errorf("remove migrated operator token from its source file: %w", err)
					}
				}
				legacySMTP := promoteLegacySMTPConfig(cfg)
				password := cfg.Server.Notifications.Email.SMTP.Password
				cfg.Server.Notifications.Email.SMTP.Password = ""
				if password != "" {
					existingSecret, secretErr := loadSMTPSecret(cfg.ConfigDir)
					if secretErr != nil {
						return nil, secretErr
					}
					if existingSecret == "" {
						if err := saveSMTPSecret(cfg.ConfigDir, password); err != nil {
							return nil, fmt.Errorf("migrate SMTP password to secrets file: %w", err)
						}
					}
					for _, path := range [][]string{{"notify", "email", "smtp_password"}, {"server", "notifications", "email", "smtp", "password"}, {"email", "password"}} {
						if err := cfg.WriteConfigPath(path, nil, true); err != nil {
							return nil, fmt.Errorf("remove migrated SMTP password from its source file: %w", err)
						}
					}
					legacySMTP = true
				}
				secretPassword, err := loadSMTPSecret(cfg.ConfigDir)
				if err != nil {
					return nil, err
				}
				cfg.Server.Notifications.Email.SMTP.Password = secretPassword
				if legacySMTP {
					if err := cfg.saveServerConfig(); err != nil {
						return nil, fmt.Errorf("migrate SMTP settings to canonical config: %w", err)
					}
				} else if migrateOperatorToken {
					if err := cfg.saveServerConfig(); err != nil {
						return nil, fmt.Errorf("move server.token to secrets file: %w", err)
					}
				}
			}
		}
	} else {
		// Create config file with defaults.
		if err := cfg.saveServerConfig(); err != nil {
			return nil, fmt.Errorf("failed to save default config: %w", err)
		}
		loadDropInConfigs(cfg.ConfigDir, cfg)
		cfg.configSnapshot, err = cfg.MarshalCommented()
		if err != nil {
			return nil, fmt.Errorf("snapshot loaded configuration: %w", err)
		}
	}
	if !cfg.SecretsUnreadable {
		if err := cfg.loadAndProtectDatabaseURL(); err != nil {
			return nil, err
		}
		if err := cfg.loadAndProtectCacheSecrets(); err != nil {
			return nil, err
		}
	} else {
		cfg.Database.SecretURL = ""
		cfg.Server.Cache.SecretURL = ""
		cfg.Server.Cache.Password = ""
		if cacheURLHasCredentials(cfg.Server.Cache.URL) {
			cfg.Server.Cache.URL = ""
		}
		if cfg.Server.Cache.URL == "" && cfg.Server.Cache.Type != "none" {
			cfg.Server.Cache.Type = "memory"
		}
	}
	if envURL := os.Getenv("DATABASE_URL"); envURL != "" && envURL != cfg.Database.ConnectionString() {
		log.Printf("WARN: ignoring DATABASE_URL because the saved database connection is authoritative")
	}
	warnIgnoredCacheEnvironment(cfg.Server.Cache)
	if !cfg.SecretsUnreadable && cfg.Data.CVE.APIKey == "" {
		apiKey, found, secretErr := loadCVEAPIKeySecret(cfg.ConfigDir)
		if secretErr != nil {
			return nil, secretErr
		}
		if found {
			cfg.Data.CVE.APIKey = apiKey
		}
	}
	if !cfg.SecretsUnreadable && cfg.Data.CVE.APIKey != "" {
		if err := cfg.persistAuthProviderSecrets(false); err != nil {
			return nil, fmt.Errorf("persist NVD API key in secrets file: %w", err)
		}
	}
	if !cfg.SecretsUnreadable && hasAuthProviderSecrets(cfg.Server.Auth) {
		if err := cfg.persistAuthProviderSecrets(false); err != nil {
			return nil, fmt.Errorf("migrate external identity secrets: %w", err)
		}
	}
	if !cfg.SecretsUnreadable {
		if err := removeAuthProviderSecretsFromConfig(cfg.ConfigDir, cfg.LogDir); err != nil {
			return nil, fmt.Errorf("remove migrated secrets from configuration files: %w", err)
		}
	}
	operatorTokenInDropIn := !cfg.SecretsUnreadable && cfg.Server.Token != ""
	if !cfg.SecretsUnreadable && cfg.Server.Token != "" {
		configuredOperatorToken = cfg.Server.Token
		cfg.Server.Token = ""
	}
	if !cfg.SecretsUnreadable && (cfg.Server.OperatorToken == "" || configuredOperatorToken != "") {
		operatorToken, generated, err := loadOrCreateOperatorToken(cfg.ConfigDir, cfg.LogDir, configuredOperatorToken)
		if err != nil {
			return nil, err
		}
		cfg.Server.OperatorToken = operatorToken
		cfg.Server.TokenGenerated = cfg.Server.TokenGenerated || generated
	}
	cfg.Server.OperatorTokenInvalid = cfg.SecretsUnreadable || !validOperatorToken(cfg.Server.OperatorToken)
	if cfg.Server.OperatorTokenInvalid && !cfg.SecretsUnreadable {
		log.Printf("ERROR: server.token is invalid; operator authentication fails closed")
	}
	if !cfg.SecretsUnreadable && operatorTokenInDropIn {
		if err := removeOperatorTokenFromDropIns(cfg.ConfigDir); err != nil {
			return nil, fmt.Errorf("remove migrated server.token from drop-in: %w", err)
		}
	}
	if !cfg.SecretsUnreadable && cfg.Server.Notifications.Email.SMTP.Password == "" {
		secretPassword, err := loadSMTPSecret(cfg.ConfigDir)
		if err != nil {
			return nil, err
		}
		cfg.Server.Notifications.Email.SMTP.Password = secretPassword
	}
	hadConfiguredEncryptionKey := !cfg.SecretsUnreadable && len(cfg.Server.Security.EncryptionKey) != 0
	if cfg.SecretsUnreadable {
		cfg.Server.Token = ""
		cfg.Server.OperatorToken = ""
		cfg.Server.Notifications.Email.SMTP.Password = ""
		cfg.Email.Password = ""
		cfg.Server.Security.EncryptionKey = nil
		cfg.Server.Security.EncryptionKeyVersion = 0
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = nil
		cfg.Server.Backup.Encryption.Password = ""
		cfg.Server.Backup.Encryption.Enabled = false
		cfg.Data.CVE.APIKey = ""
		cfg.Database.SecretURL = ""
		cfg.Database.Password = ""
		cfg.Server.Cache.SecretURL = ""
		cfg.Server.Cache.Password = ""
		if cacheURLHasCredentials(cfg.Server.Cache.URL) {
			cfg.Server.Cache.URL = ""
		}
		if databaseURLHasCredentials(cfg.Database.URL) {
			cfg.Database.URL = ""
		}
		clearAuthProviderSecrets(&cfg.Server.Auth)
	}
	if !cfg.SecretsUnreadable {
		encryptionKey, encryptionKeyVersion, err := loadOrCreateEncryptionKey(cfg.ConfigDir, cfg.LogDir, cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion)
		if err != nil {
			return nil, err
		}
		cfg.Server.Security.EncryptionKey = encryptionKey
		cfg.Server.Security.EncryptionKeyVersion = encryptionKeyVersion
		dnsCredentialInput := cfg.Server.SSL.LetsEncrypt.DNSCredentials
		if len(dnsCredentialInput) > 0 {
			updates := make(map[string]*string, len(dnsCredentialInput))
			for name, value := range dnsCredentialInput {
				copyValue := value
				updates[name] = &copyValue
			}
			if _, err := SaveDNSCredentials(cfg.ConfigDir, encryptionKey, updates, false); err != nil {
				return nil, fmt.Errorf("encrypt DNS-01 credentials: %w", err)
			}
		}
		dnsCredentials, err := LoadDNSCredentials(cfg.ConfigDir, encryptionKey)
		if err != nil {
			return nil, fmt.Errorf("load DNS-01 credentials: %w", err)
		}
		cfg.Server.SSL.LetsEncrypt.DNSCredentials = dnsCredentials
		if cfg.Server.SSL.LetsEncrypt.Challenge == "dns-01" && cfg.Server.SSL.LetsEncrypt.DNSProvider != "" {
			if missing := sslservice.ValidateDNSProvider(cfg.Server.SSL.LetsEncrypt.DNSProvider, dnsCredentials); len(missing) > 0 {
				log.Printf("ERROR: DNS-01 provider configuration needs variables: %s", strings.Join(missing, ", "))
			}
		}
		needsSecretRewrite, err := loadAuthProviderSecrets(cfg, encryptionKey)
		if err != nil {
			return nil, err
		}
		if needsSecretRewrite {
			if err := cfg.persistAuthProviderSecrets(false); err != nil {
				return nil, fmt.Errorf("encrypt external identity secrets: %w", err)
			}
		}
		backupPassword, err := LoadBackupEncryptionPassword(cfg.ConfigDir, encryptionKey)
		if err != nil {
			return nil, err
		}
		cfg.Server.Backup.Encryption.Password = backupPassword
		cfg.Server.Backup.Encryption.Enabled = backupPassword != ""
		if hadConfiguredEncryptionKey || len(dnsCredentialInput) > 0 || legacySSLConfig {
			if err := cfg.Save(); err != nil {
				return nil, fmt.Errorf("remove migrated encryption key from server configuration: %w", err)
			}
		}
	}

	if !cfg.SecretsUnreadable {
		if err := cfg.loadContactWebhookSecrets(); err != nil {
			return nil, fmt.Errorf("load contact webhook signing secrets: %w", err)
		}
	}

	// Override with environment variables
	cfg.loadFromEnv()
	cfg.normalizeCSRFSecure()
	normalizeSMTPConfig(cfg)
	syncLegacySMTPConfig(cfg)

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		log.Printf("WARN: configuration contains an invalid value (%v); using runtime defaults", err)
		if resetErr := resetConfigDefaults(cfg); resetErr != nil {
			return nil, fmt.Errorf("restore default configuration: %w", resetErr)
		}
		if !cfg.SecretsUnreadable {
			if err := restoreConfigSecrets(cfg); err != nil {
				return nil, fmt.Errorf("restore configuration secrets: %w", err)
			}
		}
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("validate default configuration: %w", err)
		}
		if err := cfg.Save(); err != nil {
			log.Printf("WARN: configuration defaults are active; corrected values could not be persisted")
		}
	}
	cfg.configSnapshot, err = cfg.MarshalCommented()
	if err != nil {
		return nil, fmt.Errorf("snapshot effective configuration: %w", err)
	}

	return cfg, nil
}

func resetConfigDefaults(cfg *Config) error {
	configDir, dataDir, cacheDir, logDir, backupDir := cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir
	snapshot := cfg.configSnapshot
	secretsUnreadable := cfg.SecretsUnreadable
	*cfg = Config{ConfigDir: configDir, DataDir: dataDir, CacheDir: cacheDir, LogDir: logDir, BackupDir: backupDir, SecretsUnreadable: secretsUnreadable, configSnapshot: snapshot}
	return cfg.setDefaults()
}

func secretsParseFailureLine(path string) (int, bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read secrets file %s: %w", path, err)
	}
	var values map[string]interface{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		line := 1
		match := regexp.MustCompile(`line ([0-9]+)`).FindStringSubmatch(err.Error())
		if len(match) == 2 {
			line, _ = strconv.Atoi(match[1])
		}
		return line, true, nil
	}
	return 0, false, nil
}

func clearAuthProviderSecrets(auth *AuthConfig) {
	for i := range auth.OIDC.Providers {
		auth.OIDC.Providers[i].ClientSecret = ""
	}
	for i := range auth.LDAP.Providers {
		auth.LDAP.Providers[i].BindPassword = ""
	}
	for i := range auth.SAML.Providers {
		auth.SAML.Providers[i].SPPrivateKeyPEM = ""
		auth.SAML.Providers[i].SPPrivateKeyPEMNext = ""
	}
}

func restoreConfigSecrets(cfg *Config) error {
	operatorToken, generated, err := loadOrCreateOperatorToken(cfg.ConfigDir, cfg.LogDir, "")
	if err != nil {
		return err
	}
	cfg.Server.OperatorToken = operatorToken
	cfg.Server.TokenGenerated = generated
	cfg.Server.OperatorTokenInvalid = !validOperatorToken(operatorToken)
	cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion, err = loadOrCreateEncryptionKey(cfg.ConfigDir, cfg.LogDir, nil, 0)
	if err != nil {
		return err
	}
	cfg.Server.Notifications.Email.SMTP.Password, err = loadSMTPSecret(cfg.ConfigDir)
	if err != nil {
		return err
	}
	cfg.Server.Backup.Encryption.Password, err = LoadBackupEncryptionPassword(cfg.ConfigDir, cfg.Server.Security.EncryptionKey)
	if err != nil {
		return err
	}
	cfg.Server.Backup.Encryption.Enabled = cfg.Server.Backup.Encryption.Password != ""
	return nil
}

func (cfg *Config) normalizeCSRFSecure() {
	value := strings.ToLower(strings.TrimSpace(cfg.Web.CSRF.Secure))
	if value == "auto" {
		cfg.Web.CSRF.Secure = value
		return
	}
	parsed, err := ParseBool(value, false)
	if err != nil {
		log.Printf("WARN: invalid web.csrf.secure value %q; using default auto", value)
		cfg.Web.CSRF.Secure = "auto"
		return
	}
	if parsed {
		cfg.Web.CSRF.Secure = "true"
	} else {
		cfg.Web.CSRF.Secure = "false"
	}
}

func normalizeSMTPConfig(cfg *Config) {
	smtp := &cfg.Server.Notifications.Email.SMTP
	if smtp.Port < 1 || smtp.Port > 65535 {
		log.Printf("WARN: invalid SMTP port %d; using 587", smtp.Port)
		smtp.Port = 587
	}
	smtp.TLS = strings.ToLower(strings.TrimSpace(smtp.TLS))
	switch smtp.TLS {
	case "auto", "starttls", "tls", "none":
	default:
		log.Printf("WARN: invalid SMTP TLS mode %q; using auto", smtp.TLS)
		smtp.TLS = "auto"
	}
}

func promoteLegacySMTPConfig(cfg *Config) bool {
	legacy := cfg.Email
	if legacy.Host == "" && legacy.Username == "" && legacy.Password == "" &&
		(legacy.From == "" || legacy.From == "no-reply@"+cfg.Server.FQDN) &&
		(legacy.FromName == "" || legacy.FromName == cfg.Server.Branding.Title) &&
		(legacy.TLSMode == "" || legacy.TLSMode == "auto") && (legacy.Port == 0 || legacy.Port == 587) && !legacy.Enabled {
		return false
	}
	canonical := &cfg.Server.Notifications.Email
	if canonical.SMTP.Host == "" && legacy.Host != "" {
		canonical.SMTP.Host = legacy.Host
	}
	if canonical.SMTP.Port == 0 || (canonical.SMTP.Port == 587 && legacy.Port != 0 && legacy.Port != 587) {
		canonical.SMTP.Port = legacy.Port
	}
	if canonical.SMTP.Username == "" {
		canonical.SMTP.Username = legacy.Username
	}
	if canonical.SMTP.Password == "" {
		canonical.SMTP.Password = legacy.Password
	}
	if canonical.SMTP.TLS == "" || (canonical.SMTP.TLS == "auto" && legacy.TLSMode != "" && legacy.TLSMode != "auto") {
		canonical.SMTP.TLS = legacy.TLSMode
	}
	if canonical.From.Name == "" || (canonical.From.Name == cfg.Server.Branding.Title && legacy.FromName != "") {
		canonical.From.Name = legacy.FromName
	}
	if canonical.From.Email == "" || (canonical.From.Email == "no-reply@"+cfg.Server.FQDN && legacy.From != "") {
		canonical.From.Email = legacy.From
	}
	return true
}

func syncLegacySMTPConfig(cfg *Config) {
	canonical := cfg.Server.Notifications.Email
	cfg.Email.Host = canonical.SMTP.Host
	cfg.Email.Port = canonical.SMTP.Port
	cfg.Email.Username = canonical.SMTP.Username
	cfg.Email.Password = canonical.SMTP.Password
	cfg.Email.TLSMode = canonical.SMTP.TLS
	cfg.Email.TLS = canonical.SMTP.TLS != "none"
	cfg.Email.FromName = canonical.From.Name
	cfg.Email.From = canonical.From.Email
}

func loadSMTPSecret(configDir string) (string, error) {
	path := filepath.Join(configDir, "secrets.yml")
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect secrets file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("refusing secrets file %s with loose permissions; run 'chmod 0600 %s'", path, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secrets file: %w", err)
	}
	var values map[string]interface{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return "", fmt.Errorf("parse secrets file: %w", err)
	}
	notify := nestedMap(values, "notify")
	email := nestedMap(notify, "email")
	password, _ := email["smtp_password"].(string)
	legacyPassword := ""
	legacyPresent := false
	if password == "" {
		server := nestedMap(values, "server")
		notifications := nestedMap(server, "notifications")
		legacyEmail := nestedMap(notifications, "email")
		smtp := nestedMap(legacyEmail, "smtp")
		legacyPassword, legacyPresent = smtp["password"].(string)
	} else {
		server := nestedMap(values, "server")
		notifications := nestedMap(server, "notifications")
		legacyEmail := nestedMap(notifications, "email")
		_, legacyPresent = nestedMap(legacyEmail, "smtp")["password"]
	}
	if password == "" && legacyPassword == "" {
		legacyEmail := nestedMap(values, "email")
		legacyPassword, legacyPresent = legacyEmail["password"].(string)
	} else if password != "" {
		legacyEmail := nestedMap(values, "email")
		_, hasLegacyEmailPassword := legacyEmail["password"]
		legacyPresent = legacyPresent || hasLegacyEmailPassword
	}
	server := nestedMap(values, "server")
	serverEmail := nestedMap(server, "email")
	serverSMTP := nestedMap(serverEmail, "smtp")
	if password == "" && legacyPassword == "" {
		legacyPassword, legacyPresent = serverSMTP["password"].(string)
	} else if password != "" {
		_, hasLegacyServerPassword := serverSMTP["password"]
		legacyPresent = legacyPresent || hasLegacyServerPassword
	}
	if password == "" && legacyPassword != "" {
		password = legacyPassword
	}
	if legacyPresent && password != "" {
		if err := saveSMTPSecret(configDir, password); err != nil {
			return "", fmt.Errorf("migrate SMTP secret path: %w", err)
		}
	}
	return password, nil
}

func saveSMTPSecret(configDir, password string) error {
	path := filepath.Join(configDir, "secrets.yml")
	values := make(map[string]interface{})
	if info, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing secrets file %s with loose permissions; run 'chmod 0600 %s'", path, path)
	}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse existing secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read existing secrets file: %w", err)
	}
	notify := ensureNestedMap(values, "notify")
	email := ensureNestedMap(notify, "email")
	email["smtp_password"] = password
	for _, legacyPath := range [][]string{
		{"server", "notifications", "email", "smtp", "password"},
		{"server", "notifications", "email", "password"},
		{"server", "email", "smtp", "password"},
		{"email", "password"},
	} {
		deleteSecretPath(values, legacyPath)
	}
	data, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("marshal secrets file: %w", err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	tmp, err := os.CreateTemp(configDir, ".secrets-*.yml")
	if err != nil {
		return fmt.Errorf("create temporary secrets file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("protect temporary secrets file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary secrets file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary secrets file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary secrets file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace secrets file: %w", err)
	}
	return nil
}

func deleteSecretPath(values map[string]interface{}, path []string) {
	if len(path) == 0 {
		return
	}
	if len(path) == 1 {
		delete(values, path[0])
		return
	}
	child := nestedMap(values, path[0])
	if child == nil {
		return
	}
	deleteSecretPath(child, path[1:])
	if len(child) == 0 {
		delete(values, path[0])
	}
}

func loadOrCreateEncryptionKey(configDir, logDir string, configured []byte, configuredVersion int) ([]byte, int, error) {
	path := filepath.Join(configDir, "secrets.yml")
	values := map[string]interface{}{}
	if info, err := os.Stat(path); err == nil {
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return nil, 0, fmt.Errorf("refusing secrets file %s with loose permissions; run 'chmod 0600 %s'", path, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, 0, fmt.Errorf("read secrets file: %w", err)
		}
		if err := yaml.Unmarshal(data, &values); err != nil {
			return nil, 0, fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, 0, fmt.Errorf("inspect secrets file: %w", err)
	}
	server := nestedMap(values, "server")
	security := nestedMap(server, "security")
	encoded, _ := security["encryption_key"].(string)
	version := configuredVersion
	if storedVersion, ok := security["encryption_key_version"].(int); ok && storedVersion > 0 {
		version = storedVersion
	}
	if version < 1 {
		version = 1
	}
	var key []byte
	if encoded != "" {
		var err error
		key, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != 32 {
			return nil, 0, fmt.Errorf("server.security.encryption_key must be base64-encoded 32-byte data")
		}
	} else if len(configured) == 32 {
		key = append([]byte(nil), configured...)
	} else if len(configured) != 0 {
		return nil, 0, fmt.Errorf("server.security.encryption_key must contain exactly 32 bytes")
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, 0, fmt.Errorf("generate encryption key: %w", err)
		}
	}
	if encoded == "" {
		security = ensureNestedMap(ensureNestedMap(values, "server"), "security")
		security["encryption_key"] = base64.StdEncoding.EncodeToString(key)
		security["encryption_key_version"] = version
		if err := writeSecretsValues(configDir, path, values); err != nil {
			return nil, 0, err
		}
		if logDir != "" {
			audit, err := os.OpenFile(filepath.Join(logDir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
			if err == nil {
				_, _ = fmt.Fprintln(audit, `{"event":"config.secret_generated","key":"server.security.encryption_key"}`)
				_ = audit.Close()
			}
		}
	}
	return key, version, nil
}

func loadOrCreateOperatorToken(configDir, logDir, configured string) (string, bool, error) {
	path := filepath.Join(configDir, "secrets.yml")
	values := map[string]interface{}{}
	if info, err := os.Stat(path); err == nil {
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return "", false, fmt.Errorf("refusing secrets file %s with loose permissions; run 'chmod 0600 %s'", path, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", false, fmt.Errorf("read secrets file: %w", err)
		}
		if err := yaml.Unmarshal(data, &values); err != nil {
			return "", false, fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return "", false, fmt.Errorf("inspect secrets file: %w", err)
	}

	serverValues := nestedMap(values, "server")
	token, _ := serverValues["token"].(string)
	generated := false
	if strings.TrimSpace(token) == "" {
		token = strings.TrimSpace(configured)
		if token == "" {
			var err error
			token, err = generateOperatorToken()
			if err != nil {
				return "", false, fmt.Errorf("generate server.token: %w", err)
			}
			generated = true
		}
		serverValues = ensureNestedMap(values, "server")
		serverValues["token"] = token
		if err := writeSecretsValues(configDir, path, values); err != nil {
			return "", false, fmt.Errorf("write server.token to secrets file: %w", err)
		}
	}
	if !validOperatorToken(token) {
		return token, false, nil
	}
	if generated && logDir != "" {
		audit, err := os.OpenFile(filepath.Join(logDir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err == nil {
			_, _ = fmt.Fprintln(audit, `{"event":"config.secret_generated","key":"server.token"}`)
			_ = audit.Close()
		}
	}
	return token, generated, nil
}

func generateOperatorToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	token := make([]byte, 32)
	limit := big.NewInt(int64(len(alphabet)))
	for index := range token {
		value, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		token[index] = alphabet[value.Int64()]
	}
	return "adm_" + string(token), nil
}

func validOperatorToken(token string) bool {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, character := range token[4:] {
		if !strings.ContainsRune(alphabet, character) {
			return false
		}
	}
	return true
}

func writeSecretsValues(configDir, path string, values map[string]interface{}) error {
	data, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("marshal secrets file: %w", err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	path, err = resolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve secrets file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create secrets file directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*.yml")
	if err != nil {
		return fmt.Errorf("create temporary secrets file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := enforcePrivatePath(tmpPath, false); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("protect temporary secrets file: %w", err)
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace secrets file: %w", err)
	}
	return nil
}

func nestedMap(values map[string]interface{}, key string) map[string]interface{} {
	if values == nil {
		return nil
	}
	child, _ := values[key].(map[string]interface{})
	return child
}

func ensureNestedMap(values map[string]interface{}, key string) map[string]interface{} {
	child := nestedMap(values, key)
	if child == nil {
		child = make(map[string]interface{})
		values[key] = child
	}
	return child
}

func hasAuthProviderSecrets(auth AuthConfig) bool {
	for _, provider := range auth.OIDC.Providers {
		if provider.ClientSecret != "" {
			return true
		}
	}
	for _, provider := range auth.LDAP.Providers {
		if provider.BindPassword != "" {
			return true
		}
	}
	for _, provider := range auth.SAML.Providers {
		if provider.SPPrivateKeyPEM != "" || provider.SPPrivateKeyPEMNext != "" {
			return true
		}
	}
	return false
}

// SaveAuthSecrets stores external identity credentials in secrets.yml.
func (cfg *Config) SaveAuthSecrets() error {
	return cfg.persistAuthProviderSecrets(true)
}

func (cfg *Config) persistAuthProviderSecrets(update bool) error {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return fmt.Errorf("configuration directory is required")
	}
	needsEncryptionKey := false
	for _, provider := range cfg.Server.Auth.SAML.Providers {
		for _, value := range []string{provider.SPPrivateKeyPEM, provider.SPPrivateKeyPEMNext} {
			if value != "" && !strings.HasPrefix(value, "enc:v1:") {
				needsEncryptionKey = true
				break
			}
		}
		if needsEncryptionKey {
			break
		}
	}
	if needsEncryptionKey && len(cfg.Server.Security.EncryptionKey) != 32 {
		key, version, err := loadOrCreateEncryptionKey(cfg.ConfigDir, cfg.LogDir, cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion)
		if err != nil {
			return err
		}
		cfg.Server.Security.EncryptionKey = key
		cfg.Server.Security.EncryptionKeyVersion = version
	}
	values, exists, err := readSecretsValues(cfg.ConfigDir)
	if err != nil {
		return err
	}
	serverValues := nestedMap(values, "server")
	authValues := nestedMap(serverValues, "auth")
	changed := false
	var oidcSecrets []namedAuthSecret
	for _, provider := range cfg.Server.Auth.OIDC.Providers {
		if provider.ClientSecret != "" {
			oidcSecrets = append(oidcSecrets, namedAuthSecret{name: provider.Name, key: "client_secret", value: provider.ClientSecret})
		}
	}
	var ldapSecrets []namedAuthSecret
	for _, provider := range cfg.Server.Auth.LDAP.Providers {
		if provider.BindPassword != "" {
			ldapSecrets = append(ldapSecrets, namedAuthSecret{name: provider.Name, key: "bind_password", value: provider.BindPassword})
		}
	}
	var samlSecrets, samlNextSecrets []namedAuthSecret
	for _, provider := range cfg.Server.Auth.SAML.Providers {
		for _, source := range []struct {
			key   string
			value string
			out   *[]namedAuthSecret
		}{{"sp_private_key_pem", provider.SPPrivateKeyPEM, &samlSecrets}, {"sp_private_key_pem_next", provider.SPPrivateKeyPEMNext, &samlNextSecrets}} {
			if source.value == "" {
				continue
			}
			value := source.value
			if !strings.HasPrefix(value, "enc:v1:") {
				value, err = encryptSAMLPrivateKeyField(cfg.Server.Security.EncryptionKey, provider.Name, source.key, value)
				if err != nil {
					return err
				}
			}
			*source.out = append(*source.out, namedAuthSecret{name: provider.Name, key: source.key, value: value})
		}
	}
	if authValues == nil && (len(oidcSecrets)+len(ldapSecrets)+len(samlSecrets)+len(samlNextSecrets) > 0 || update && exists) {
		authValues = ensureNestedMap(ensureNestedMap(values, "server"), "auth")
	}
	if authValues != nil {
		for _, item := range []struct {
			family    string
			key       string
			secrets   []namedAuthSecret
			providers []string
		}{
			{family: "oidc", key: "client_secret", secrets: oidcSecrets, providers: oidcProviderNames(cfg.Server.Auth.OIDC.Providers)},
			{family: "ldap", key: "bind_password", secrets: ldapSecrets, providers: ldapProviderNames(cfg.Server.Auth.LDAP.Providers)},
			{family: "saml", key: "sp_private_key_pem", secrets: samlSecrets, providers: samlProviderNames(cfg.Server.Auth.SAML.Providers)},
			{family: "saml", key: "sp_private_key_pem_next", secrets: samlNextSecrets, providers: samlProviderNames(cfg.Server.Auth.SAML.Providers)},
		} {
			familyValues, _ := authValues[item.family].(map[string]interface{})
			if familyValues == nil {
				familyValues = make(map[string]interface{})
				authValues[item.family] = familyValues
			}
			if item.family == "oidc" {
				changed = mergeNamedAuthSecrets(familyValues, item.key, item.secrets, item.providers, update) || changed
			} else {
				changed = mergeNamedAuthSecrets(familyValues, item.key, item.secrets, item.providers, update) || changed
			}
		}
	}
	if cfg.Data.CVE.APIKey != "" {
		cveValues := ensureNestedMap(ensureNestedMap(values, "data"), "cve")
		if current, _ := cveValues["api_key"].(string); current != cfg.Data.CVE.APIKey {
			cveValues["api_key"] = cfg.Data.CVE.APIKey
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return writeSecretsValues(cfg.ConfigDir, filepath.Join(cfg.ConfigDir, "secrets.yml"), values)
}

type namedAuthSecret struct {
	name  string
	key   string
	value string
}

func readSecretsValues(configDir string) (map[string]interface{}, bool, error) {
	path := filepath.Join(configDir, "secrets.yml")
	values := make(map[string]interface{})
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return values, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect secrets file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, false, fmt.Errorf("refusing secrets file %s with loose permissions; run 'chmod 0600 %s'", path, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read secrets file: %w", err)
	}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, false, fmt.Errorf("parse secrets file: %w", err)
	}
	return values, true, nil
}

func mergeNamedAuthSecrets(family map[string]interface{}, key string, updates []namedAuthSecret, providerNames []string, update bool) bool {
	old, _ := family["providers"].([]interface{})
	byName := make(map[string]namedAuthSecret, len(updates))
	for _, secret := range updates {
		byName[secret.name] = secret
	}
	allowed := make(map[string]struct{}, len(providerNames))
	for _, name := range providerNames {
		allowed[name] = struct{}{}
	}
	result := make([]interface{}, 0, len(old)+len(updates))
	seen := make(map[string]bool)
	changed := false
	for _, entry := range old {
		item, ok := entry.(map[string]interface{})
		if !ok {
			result = append(result, entry)
			continue
		}
		name, _ := item["name"].(string)
		if update {
			if _, keep := allowed[name]; !keep {
				changed = true
				continue
			}
		}
		secret, hasUpdate := byName[name]
		if hasUpdate {
			if current, exists := item[key]; update || !exists {
				if current != secret.value {
					item[key] = secret.value
					changed = true
				}
			}
			seen[name] = true
		} else if update {
			if _, exists := item[key]; exists {
				delete(item, key)
				changed = true
			}
		}
		if len(item) > 1 {
			result = append(result, item)
		} else {
			changed = true
		}
	}
	for _, secret := range updates {
		if seen[secret.name] {
			continue
		}
		result = append(result, map[string]interface{}{"name": secret.name, key: secret.value})
		changed = true
	}
	if changed {
		if len(result) == 0 {
			delete(family, "providers")
		} else {
			family["providers"] = result
		}
	}
	return changed
}

func oidcProviderNames(providers OIDCProviders) []string {
	result := make([]string, 0, len(providers))
	for _, provider := range providers {
		result = append(result, provider.Name)
	}
	return result
}

func ldapProviderNames(providers LDAPProviders) []string {
	result := make([]string, 0, len(providers))
	for _, provider := range providers {
		result = append(result, provider.Name)
	}
	return result
}

func samlProviderNames(providers SAMLProviders) []string {
	result := make([]string, 0, len(providers))
	for _, provider := range providers {
		result = append(result, provider.Name)
	}
	return result
}

func loadAuthProviderSecrets(cfg *Config, key []byte) (bool, error) {
	values, exists, err := readSecretsValues(cfg.ConfigDir)
	if err != nil || !exists {
		return false, err
	}
	serverValues := nestedMap(values, "server")
	authValues := nestedMap(serverValues, "auth")
	needsRewrite := false
	for index := range cfg.Server.Auth.OIDC.Providers {
		if value, ok := namedSecretValue(authValues, "oidc", cfg.Server.Auth.OIDC.Providers[index].Name, "client_secret"); ok {
			cfg.Server.Auth.OIDC.Providers[index].ClientSecret = value
		}
	}
	for index := range cfg.Server.Auth.LDAP.Providers {
		if value, ok := namedSecretValue(authValues, "ldap", cfg.Server.Auth.LDAP.Providers[index].Name, "bind_password"); ok {
			cfg.Server.Auth.LDAP.Providers[index].BindPassword = value
		}
	}
	for index := range cfg.Server.Auth.SAML.Providers {
		provider := &cfg.Server.Auth.SAML.Providers[index]
		for _, target := range []struct {
			key   string
			value *string
		}{{"sp_private_key_pem", &provider.SPPrivateKeyPEM}, {"sp_private_key_pem_next", &provider.SPPrivateKeyPEMNext}} {
			value, ok := namedSecretValue(authValues, "saml", provider.Name, target.key)
			if !ok {
				continue
			}
			if strings.HasPrefix(value, "enc:v1:") {
				value, err = decryptSAMLPrivateKeyField(key, provider.Name, target.key, value)
				if err != nil {
					return false, err
				}
			} else {
				needsRewrite = true
			}
			*target.value = value
		}
	}
	return needsRewrite, nil
}

func loadCVEAPIKeySecret(configDir string) (string, bool, error) {
	values, exists, err := readSecretsValues(configDir)
	if err != nil || !exists {
		return "", false, err
	}
	data := nestedMap(values, "data")
	cve := nestedMap(data, "cve")
	value, ok := cve["api_key"].(string)
	return value, ok && value != "", nil
}

func namedSecretValue(auth map[string]interface{}, family, name, key string) (string, bool) {
	familyValues := nestedMap(auth, family)
	providers, _ := familyValues["providers"].([]interface{})
	for _, entry := range providers {
		item, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		providerName, _ := item["name"].(string)
		if providerName == name {
			value, exists := item[key].(string)
			return value, exists
		}
	}
	return "", false
}

func encryptSAMLPrivateKeyField(key []byte, provider, field, value string) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("server.security.encryption_key must contain exactly 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("initialize SAML private-key encryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("initialize SAML private-key encryption: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate SAML private-key nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), []byte(samlPrivateKeySecretPath(provider, field)))
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSAMLPrivateKey(key []byte, provider, value string) (string, error) {
	return decryptSAMLPrivateKeyField(key, provider, "sp_private_key_pem", value)
}

func decryptSAMLPrivateKeyField(key []byte, provider, field, value string) (string, error) {
	if len(key) != 32 || !strings.HasPrefix(value, "enc:v1:") {
		return "", fmt.Errorf("invalid encrypted SAML private-key secret")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", fmt.Errorf("decode encrypted SAML private key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("initialize SAML private-key decryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("initialize SAML private-key decryption: %w", err)
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", fmt.Errorf("invalid encrypted SAML private-key secret")
	}
	plaintext, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(samlPrivateKeySecretPath(provider, field)))
	if err != nil {
		return "", fmt.Errorf("decrypt SAML private-key secret: %w", err)
	}
	return string(plaintext), nil
}

func samlPrivateKeySecretPath(provider, field string) string {
	return "server.auth.saml.providers." + provider + "." + field
}

func removeAuthProviderSecretsFromConfig(configDir, logDir string) error {
	legacyWebhookSecretFound := false
	paths := []string{filepath.Join(configDir, "server.yml")}
	for _, dropInDir := range configDropInDirectories(configDir) {
		entries, err := os.ReadDir(dropInDir)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("read config drop-in directory: %w", err)
		}
		for _, entry := range entries {
			if !isConfigDropInName(entry.Name()) {
				continue
			}
			path := filepath.Join(dropInDir, entry.Name())
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				continue
			}
			relative, err := filepath.Rel(dropInDir, resolved)
			if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				continue
			}
			paths = append(paths, resolved)
		}
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read config file for secret migration: %w", err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			log.Printf("WARN: skipping secret migration for invalid configuration file %s", filepath.Base(path))
			continue
		}
		changed := removeProviderSecretField(&document, []string{"server", "auth", "oidc", "providers"}, "client_secret")
		changed = removeProviderSecretField(&document, []string{"server", "auth", "ldap", "providers"}, "bind_password") || changed
		changed = removeProviderSecretField(&document, []string{"server", "auth", "saml", "providers"}, "sp_private_key_pem") || changed
		changed = removeProviderSecretField(&document, []string{"server", "auth", "saml", "providers"}, "sp_private_key_pem_next") || changed
		changed = removeConfigPath(&document, []string{"data", "cve", "api_key"}) || changed
		if removeConfigPath(&document, []string{"server", "security", "webhook_secret"}) {
			legacyWebhookSecretFound = true
			changed = true
		}
		if !changed {
			continue
		}
		updated, err := yaml.Marshal(&document)
		if err != nil {
			return fmt.Errorf("marshal config file after secret migration: %w", err)
		}
		writePath, err := resolvePathForWrite(path)
		if err != nil {
			return fmt.Errorf("resolve config file for secret migration: %w", err)
		}
		if err := migrateConfigFileInPlace(writePath, data, updated); err != nil {
			return fmt.Errorf("rewrite config file after secret migration: %w", err)
		}
	}
	if legacyWebhookSecretFound {
		if err := appendConfigSecretMigrationAudit(logDir, []string{"server.security.webhook_secret"}); err != nil {
			return err
		}
	}
	return nil
}

func appendConfigSecretMigrationAudit(logDir string, keys []string) error {
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("create config secret migration audit directory: %w", err)
	}
	event, err := json.Marshal(struct {
		Event string   `json:"event"`
		Keys  []string `json:"keys"`
	}{Event: "config.secret_migrated", Keys: keys})
	if err != nil {
		return fmt.Errorf("encode config secret migration audit event: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(logDir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open config secret migration audit log: %w", err)
	}
	if _, err := file.Write(append(event, '\n')); err != nil {
		_ = file.Close()
		return fmt.Errorf("write config secret migration audit event: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync config secret migration audit event: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close config secret migration audit log: %w", err)
	}
	return nil
}

func removeConfigPath(document *yaml.Node, path []string) bool {
	root := document
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	for _, segment := range path[:len(path)-1] {
		if root == nil || root.Kind != yaml.MappingNode {
			return false
		}
		var next *yaml.Node
		for index := 0; index+1 < len(root.Content); index += 2 {
			if root.Content[index].Value == segment {
				next = root.Content[index+1]
				break
			}
		}
		root = next
	}
	if root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == path[len(path)-1] {
			root.Content = append(root.Content[:index], root.Content[index+2:]...)
			return true
		}
	}
	return false
}

func removeProviderSecretField(document *yaml.Node, path []string, secretField string) bool {
	var root *yaml.Node
	if document.Kind == yaml.DocumentNode && len(document.Content) > 0 {
		root = document.Content[0]
	} else {
		root = document
	}
	for _, segment := range path {
		if root == nil || root.Kind != yaml.MappingNode {
			return false
		}
		var next *yaml.Node
		for index := 0; index+1 < len(root.Content); index += 2 {
			if root.Content[index].Value == segment {
				next = root.Content[index+1]
				break
			}
		}
		root = next
	}
	if root == nil || root.Kind != yaml.SequenceNode {
		return false
	}
	changed := false
	for _, provider := range root.Content {
		if provider.Kind != yaml.MappingNode {
			continue
		}
		for index := 0; index+1 < len(provider.Content); index += 2 {
			if provider.Content[index].Value == secretField {
				provider.Content = append(provider.Content[:index], provider.Content[index+2:]...)
				changed = true
				index -= 2
			}
		}
	}
	return changed
}

// ensureDirectories creates all required directories
func (cfg *Config) ensureDirectories() error {
	dirs := []string{
		cfg.ConfigDir,
		cfg.DataDir,
		cfg.CacheDir,
		cfg.LogDir,
		filepath.Join(cfg.DataDir, "db"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}
	if err := os.MkdirAll(cfg.BackupDir, 0755); err != nil {
		log.Printf("Warning: backup directory %s is unavailable: %v", cfg.BackupDir, err)
	}

	return nil
}

// directoryOverride validates a command-line or environment filesystem path.
func directoryOverride(flagValue, envName string) (string, error) {
	value := flagValue
	if value == "" {
		value = os.Getenv(envName)
	}
	if value == "" {
		return "", nil
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return "", fmt.Errorf("path contains a control character")
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(value), "/") {
		if segment == ".." {
			return "", fmt.Errorf("path traversal is not allowed")
		}
	}
	cleaned := filepath.Clean(value)
	if !filepath.IsAbs(cleaned) {
		absolute, err := filepath.Abs(cleaned)
		if err != nil {
			return "", fmt.Errorf("resolve relative path: %w", err)
		}
		cleaned = absolute
	}
	return cleaned, nil
}

func determineCacheDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if dir := os.Getenv("CACHE_DIR"); dir != "" {
		return dir
	}
	if _, err := os.Stat("./cache"); err == nil {
		return "./cache"
	}
	return appPaths.GetCacheDir()
}

func determineBackupDir(flagValue, dataDir string) string {
	if flagValue != "" {
		return flagValue
	}
	if dir := os.Getenv("BACKUP_DIR"); dir != "" {
		return dir
	}
	systemDir := appPaths.GetBackupDir()
	if backupDirectoryWritable(systemDir) {
		return systemDir
	}
	if getEUID() == 0 {
		return filepath.Join(dataDir, "backup")
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		homeDir = "."
	}
	return filepath.Join(homeDir, ".local", "share", "Backups", "casapps", "cassocial")
}

func backupDirectoryWritable(dir string) bool {
	if dir == "" {
		return false
	}
	root := filepath.Dir(filepath.Dir(dir))
	if _, err := os.Stat(root); err != nil {
		return false
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return false
	}
	file, err := os.CreateTemp(dir, ".cassocial-write-test-*")
	if err != nil {
		return false
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return false
	}
	if err := os.Remove(name); err != nil {
		return false
	}
	return true
}

// Validate validates the configuration
func (cfg *Config) Validate() error {
	cfg.Limit.normalize()
	cfg.normalizeBackupConfig()
	cfg.Features.CustomDomains.setDefaults()
	if err := cfg.Features.CustomDomains.Validate(); err != nil {
		return err
	}
	if err := cfg.normalizeClusterConfig(); err != nil {
		return err
	}
	if err := cfg.Server.I18N.Validate(); err != nil {
		return err
	}
	if err := cfg.Server.Branding.Validate(cfg.Server.I18N); err != nil {
		return err
	}
	if err := cfg.Server.Security.Password.Normalize(cfg.Server.Compliance); err != nil {
		return err
	}
	if err := cfg.Server.Security.MFA.Normalize(); err != nil {
		return err
	}
	if err := cfg.Server.Security.AccountLockout.Normalize(); err != nil {
		return err
	}
	if err := cfg.Server.Security.IPBlock.Normalize(); err != nil {
		return err
	}
	if cfg.Server.Auth.Require2FA && !cfg.Server.Auth.Allow2FA {
		return fmt.Errorf("user.auth.allow_2fa must be true when user.auth.require_2fa is enabled")
	}
	if cfg.Server.Auth.PasswordResetTTL == "" {
		cfg.Server.Auth.PasswordResetTTL = "1h"
	}
	if cfg.Server.Auth.PartialSessionTTL == "" {
		cfg.Server.Auth.PartialSessionTTL = "5m"
	}
	if ttl, err := time.ParseDuration(cfg.Server.Auth.PartialSessionTTL); err != nil || ttl < time.Minute || ttl > 15*time.Minute {
		log.Printf("WARN: invalid user.auth.partial_session_ttl; using 5m")
		cfg.Server.Auth.PartialSessionTTL = "5m"
	}
	if ttl, err := time.ParseDuration(cfg.Server.Auth.PasswordResetTTL); err != nil || ttl <= 0 {
		log.Printf("WARN: invalid user.password_reset_ttl; using 1h")
		cfg.Server.Auth.PasswordResetTTL = "1h"
	}
	if cfg.Server.Update.Branch == "" {
		cfg.Server.Update.Branch = "stable"
	}
	branch, err := NormalizeUpdateBranch(cfg.Server.Update.Branch)
	if err != nil {
		log.Printf("Warning: invalid server.update.branch; using stable")
		branch = "stable"
	}
	cfg.Server.Update.Branch = branch
	if cfg.Server.Update.DeferDays < 0 || cfg.Server.Update.DeferDays > 365 {
		log.Printf("Warning: invalid server.update.defer_days; using 0")
		cfg.Server.Update.DeferDays = 0
	}
	if err := ValidatePrivacySettings(cfg.Server.Privacy); err != nil {
		return err
	}
	if err := cfg.Web.Announcements.Validate(); err != nil {
		return err
	}
	if cfg.Web.Reports.RateLimitPerMinute < 1 || cfg.Web.Reports.RateLimitPerMinute > 10000 || cfg.Web.Reports.RateLimitPerIPBurst < 1 || cfg.Web.Reports.RateLimitPerIPBurst > 10000 {
		return fmt.Errorf("web.reports rate limits must be between 1 and 10000")
	}
	if cfg.Web.CSP.ReportsSampleRate < 0 || cfg.Web.CSP.ReportsSampleRate > 1 {
		return fmt.Errorf("web.csp.reports_sample_rate must be between 0.0 and 1.0")
	}
	if cfg.Web.HSTS.MaxAgeSeconds < 0 {
		return fmt.Errorf("web.hsts.max_age_seconds must be zero or greater")
	}
	if cfg.Web.Headers.NEL.SampleRate < 0 || cfg.Web.Headers.NEL.SampleRate > 1 {
		return fmt.Errorf("web.headers.nel.sample_rate must be between 0.0 and 1.0")
	}
	if cfg.Data.CVE.Source == "" {
		cfg.Data.CVE.Source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	nvdURL, nvdErr := url.ParseRequestURI(cfg.Data.CVE.Source)
	if nvdErr != nil || nvdURL.Scheme != "https" || nvdURL.Host == "" {
		return fmt.Errorf("data.cve.source must be an HTTPS URL")
	}
	if cfg.Data.Trivy.Source == "" {
		cfg.Data.Trivy.Source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if !validTrivySourceReference(cfg.Data.Trivy.Source) {
		return fmt.Errorf("data.trivy.source must be a registry/repository:tag reference")
	}
	maintenance := &cfg.Server.Maintenance
	if maintenance.SelfHealing.RetryInterval == "" {
		maintenance.SelfHealing.RetryInterval = "30s"
	}
	if interval, err := time.ParseDuration(maintenance.SelfHealing.RetryInterval); err != nil || interval <= 0 {
		log.Printf("WARN: invalid server.maintenance.self_healing.retry_interval; using 30s")
		maintenance.SelfHealing.RetryInterval = "30s"
	}
	if maintenance.SelfHealing.MaxAttempts < 0 {
		log.Printf("WARN: invalid server.maintenance.self_healing.max_attempts; using 0")
		maintenance.SelfHealing.MaxAttempts = 0
	}
	if maintenance.Cleanup.DiskThreshold < 1 || maintenance.Cleanup.DiskThreshold > 100 {
		log.Printf("WARN: invalid server.maintenance.cleanup.disk_threshold; using 90")
		maintenance.Cleanup.DiskThreshold = 90
	}
	if maintenance.Cleanup.LogRetentionDays < 1 {
		log.Printf("WARN: invalid server.maintenance.cleanup.log_retention_days; using 7")
		maintenance.Cleanup.LogRetentionDays = 7
	}
	position := cfg.Server.Notifications.WebUI.Position
	if position != "top-right" && position != "top-left" && position != "bottom-right" && position != "bottom-left" {
		return fmt.Errorf("server.notifications.webui.position must be top-right, top-left, bottom-right, or bottom-left")
	}
	if cfg.Server.Notifications.WebUI.Duration < 0 || cfg.Server.Notifications.WebUI.WarningDuration < 0 {
		return fmt.Errorf("server.notifications.webui durations must be zero or greater")
	}
	if cfg.Server.Users.Registration.Mode != "open" && cfg.Server.Users.Registration.Mode != "private" {
		log.Printf("WARN: invalid server.users.registration.mode %q; using open", cfg.Server.Users.Registration.Mode)
		cfg.Server.Users.Registration.Mode = "open"
	}
	if err := validateUserRoles(&cfg.Server.Users.Roles); err != nil {
		return err
	}
	switch cfg.Server.Users.Registration.InviteExpiration {
	case "1h", "6h", "24h", "48h", "7d":
	default:
		log.Printf("WARN: invalid server.users.registration.invite_expiration %q; using 7d", cfg.Server.Users.Registration.InviteExpiration)
		cfg.Server.Users.Registration.InviteExpiration = "7d"
	}
	if err := validateAdminPath(cfg.Server.AdminPath); err != nil {
		log.Printf("ERROR: %v; reverting server.admin_path to administration", err)
		cfg.Server.AdminPath = "administration"
	}
	baseURL, err := normalizeConfiguredBaseURL(cfg.Server.BaseURL)
	if err != nil {
		return err
	}
	cfg.Server.BaseURL = baseURL
	publicOrigin, err := normalizePublicOrigin(cfg.Server.PublicOrigin)
	if err != nil {
		return err
	}
	cfg.Server.PublicOrigin = publicOrigin
	if err := cfg.Server.Cache.Validate(); err != nil {
		return err
	}
	if cfg.Server.URLDetection.MinSamples < 1 || cfg.Server.URLDetection.MinSamples > 10000 {
		log.Printf("WARN: invalid server.url_detection.min_samples; using 3")
		cfg.Server.URLDetection.MinSamples = 3
	}
	if cfg.Server.URLDetection.SampleWindow == "" {
		cfg.Server.URLDetection.SampleWindow = "5m"
	}
	if window, parseErr := time.ParseDuration(cfg.Server.URLDetection.SampleWindow); parseErr != nil || window <= 0 {
		log.Printf("WARN: invalid server.url_detection.sample_window; using 5m")
		cfg.Server.URLDetection.SampleWindow = "5m"
	}
	if err := cfg.Web.Security.Validate(); err != nil {
		return err
	}
	if cfg.Server.I2P != (I2PConfig{}) {
		if err := cfg.Server.I2P.Validate(); err != nil {
			return err
		}
	}
	if err := cfg.RateLimit.Validate(); err != nil {
		return err
	}
	if err := cfg.Server.Tracking.Validate(); err != nil {
		return err
	}
	for _, entry := range cfg.Server.Security.Allowlist {
		if strings.TrimSpace(entry.Description) == "" {
			return fmt.Errorf("server.security.allowlist descriptions must not be empty")
		}
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.CIDR)); err != nil {
			address, addressErr := netip.ParseAddr(strings.TrimSpace(entry.CIDR))
			if addressErr != nil {
				return fmt.Errorf("invalid server.security.allowlist CIDR %q", entry.CIDR)
			}
			if address.Is4In6() {
				return fmt.Errorf("server.security.allowlist address %q must use a native IPv4 or IPv6 address", entry.CIDR)
			}
		} else if prefix.Addr().Is4In6() {
			return fmt.Errorf("server.security.allowlist CIDR %q must use a native IPv4 or IPv6 address", entry.CIDR)
		}
	}
	blocklists := &cfg.Server.Security.Blocklists
	if blocklists.Action == "" {
		blocklists.Action = "reject"
	}
	if blocklists.Action != "reject" && blocklists.Action != "drop" {
		return fmt.Errorf("server.security.blocklists.action must be reject or drop")
	}
	if len(blocklists.RejectMessage) > 255 {
		return fmt.Errorf("server.security.blocklists.reject_message must be at most 255 characters")
	}
	blocklistID := regexp.MustCompile(`^[a-z0-9_]+$`)
	seenBlocklists := map[string]bool{"firehol_level1": true}
	for index, source := range blocklists.ExtraSources {
		if len(source.ID) > 64 || !blocklistID.MatchString(source.ID) || seenBlocklists[source.ID] {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].id is invalid or duplicated", index)
		}
		seenBlocklists[source.ID] = true
		if source.Type != "ip" && source.Type != "domain" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].type must be ip or domain", index)
		}
		parsedURL, err := url.ParseRequestURI(source.URL)
		if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" || parsedURL.User != nil || len(source.URL) > 2048 {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].url must be an HTTPS URL", index)
		}
	}
	for _, country := range append(append([]string{}, cfg.Server.GeoIP.DenyCountries...), cfg.Server.GeoIP.AllowCountries...) {
		if len(country) != 2 || country != strings.ToUpper(country) || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
			return fmt.Errorf("invalid GeoIP country code %q (must be uppercase ISO 3166-1 alpha-2)", country)
		}
	}
	for name, countries := range cfg.Server.GeoIP.Presets {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("GeoIP preset names must not be empty")
		}
		for _, country := range countries {
			if len(country) != 2 || country != strings.ToUpper(country) || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				return fmt.Errorf("invalid country code %q in GeoIP preset %q", country, name)
			}
		}
	}
	// Validate server config
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		return fmt.Errorf("invalid port: %d (must be 1-65535)", cfg.Server.Port)
	}
	if cfg.Server.PortPair && (!cfg.Server.SSL.Enabled || cfg.Server.HTTPSPort < 1 || cfg.Server.HTTPSPort > 65535 || cfg.Server.HTTPSPort == cfg.Server.Port) {
		return fmt.Errorf("server.port HTTP,HTTPS pairs require SSL enabled and distinct valid ports")
	}
	if cfg.Server.Security.Reports.RetentionDays < 1 || cfg.Server.Security.Reports.RetentionDays > 36500 {
		return fmt.Errorf("security.reports.retention_days must be between 1 and 36500")
	}
	if cfg.Server.TrustedProxies.ClientIPHeader != "" && cfg.Server.TrustedProxies.ClientIPHeader != "auto" {
		switch strings.ToLower(cfg.Server.TrustedProxies.ClientIPHeader) {
		case "x-forwarded-for", "forwarded", "cf-connecting-ip", "true-client-ip", "x-real-ip", "x-client-ip":
		default:
			return fmt.Errorf("server.trusted_proxies.client_ip_header is not a supported header")
		}
	}
	for _, proxy := range cfg.Server.TrustedProxies.Additional {
		if !validTrustedProxyEntry(proxy) {
			return fmt.Errorf("invalid server.trusted_proxies.additional entry %q", proxy)
		}
	}

	if cfg.Server.Mode != "production" && cfg.Server.Mode != "development" && cfg.Server.Mode != "debug" {
		return fmt.Errorf("invalid mode: %s (must be 'production', 'development', or 'debug')", cfg.Server.Mode)
	}

	// Validate the driver here; database URL errors are handled by the
	// connection boundary so startup can enter maintenance without substituting
	// a different database.
	validDrivers := map[string]bool{"sqlite": true, "pgx": true, "postgres": true, "mysql": true, "mssql": true, "sqlserver": true, "libsql": true, "turso": true}
	if !validDrivers[cfg.Database.Driver] {
		return fmt.Errorf("invalid database driver: %s (must be sqlite, pgx, postgres, mysql, mssql, or libsql)", cfg.Database.Driver)
	}

	// Validate logging config
	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLevels[cfg.Logging.Level] {
		return fmt.Errorf("invalid log level: %s (must be debug, info, warn, or error)", cfg.Logging.Level)
	}

	validFormats := map[string]bool{"text": true, "json": true}
	if !validFormats[cfg.Logging.Format] {
		return fmt.Errorf("invalid log format: %s (must be text or json)", cfg.Logging.Format)
	}

	if cfg.Web.CSRF.Enabled {
		if cfg.Web.CSRF.TokenLength < 16 || cfg.Web.CSRF.TokenLength > 128 {
			return fmt.Errorf("web.csrf.token_length must be between 16 and 128 bytes")
		}
		if cfg.Web.CSRF.Secure != "auto" && cfg.Web.CSRF.Secure != "true" && cfg.Web.CSRF.Secure != "false" {
			return fmt.Errorf("web.csrf.secure must be auto, true, or false")
		}
		for _, exemptPath := range cfg.Web.CSRF.ExemptPaths {
			if !strings.HasPrefix(exemptPath, "/") || exemptPath == "/api" || strings.HasPrefix(exemptPath, "/api/") {
				return fmt.Errorf("web.csrf.exempt_paths entries must be frontend paths")
			}
		}
	}

	return nil
}

func validateLibSQLDatabaseURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("invalid database URL for key server.database.url")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "libsql" && scheme != "https" && scheme != "http" {
		return fmt.Errorf("unsupported libSQL database URL scheme for key server.database.url")
	}
	if parsed.RawQuery != "" {
		return fmt.Errorf("database URL query parameters are not allowed for key server.database.url")
	}
	if scheme != "http" {
		return nil
	}
	host := parsed.Hostname()
	addresses := make([]netip.Addr, 0, 1)
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		addresses = append(addresses, address.Unmap())
	} else {
		resolved, lookupErr := net.LookupIP(host)
		if lookupErr != nil || len(resolved) == 0 {
			return fmt.Errorf("http libSQL database URL host must resolve to loopback or private addresses")
		}
		for _, address := range resolved {
			parsedAddress, ok := netip.AddrFromSlice(address)
			if !ok {
				return fmt.Errorf("http libSQL database URL host must resolve to loopback or private addresses")
			}
			addresses = append(addresses, parsedAddress.Unmap())
		}
	}
	for _, address := range addresses {
		if !address.IsLoopback() && !address.IsPrivate() {
			return fmt.Errorf("http libSQL database URL host must resolve to loopback or private addresses")
		}
	}
	return nil
}

func validateUserRoles(roles *UserRolesConfig) error {
	if roles.Available == nil {
		roles.Available = []string{"admin", "moderator", "user"}
	}
	if roles.Default == "" {
		roles.Default = "user"
	}
	if roles.Permissions == nil {
		roles.Permissions = map[string][]string{}
	}
	validPermissions := map[string]bool{"read": true, "write": true, "delete": true, "moderate": true}
	builtins := map[string]bool{"admin": true, "moderator": true, "user": true}
	rolePattern := regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	available := make(map[string]bool, len(roles.Available))
	for index, name := range roles.Available {
		if name != strings.ToLower(strings.TrimSpace(name)) || !rolePattern.MatchString(name) {
			return fmt.Errorf("server.users.roles.available[%d] must be a lowercase role slug", index)
		}
		if available[name] {
			return fmt.Errorf("server.users.roles.available contains duplicate role %q", name)
		}
		available[name] = true
	}
	for name := range builtins {
		if !available[name] {
			return fmt.Errorf("server.users.roles.available must include built-in role %q", name)
		}
	}
	if !available[roles.Default] {
		return fmt.Errorf("server.users.roles.default must name an available role")
	}
	for name, permissions := range roles.Permissions {
		if !available[name] || builtins[name] {
			return fmt.Errorf("server.users.roles.permissions may define available custom roles only")
		}
		seen := map[string]bool{}
		for _, permission := range permissions {
			if !validPermissions[permission] || seen[permission] {
				return fmt.Errorf("server.users.roles.permissions.%s contains an unknown or duplicate permission %q", name, permission)
			}
			seen[permission] = true
		}
	}
	for _, name := range roles.Available {
		if !builtins[name] {
			if _, ok := roles.Permissions[name]; !ok {
				return fmt.Errorf("server.users.roles.permissions.%s is required for custom roles", name)
			}
		}
	}
	return nil
}

// NormalizeUpdateBranch maps supported aliases to the stored channel names.
func NormalizeUpdateBranch(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("must be stable, beta, or devel")
	}
}

func validTrivySourceReference(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "://") || strings.ContainsAny(value, "?#@ ") {
		return false
	}
	separator := strings.IndexByte(value, '/')
	if separator <= 0 || separator == len(value)-1 {
		return false
	}
	host, image := strings.ToLower(value[:separator]), value[separator+1:]
	if !validTrustedProxyEntry(host) || net.ParseIP(host) != nil || strings.Contains(host, ":") {
		return false
	}
	colon := strings.LastIndexByte(image, ':')
	if colon <= 0 || colon == len(image)-1 {
		return false
	}
	return !strings.Contains(image[:colon], "..") && !strings.Contains(image[:colon], "//")
}

var adminPathPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`)

func validateAdminPath(value string) error {
	if len(value) < 2 || len(value) > 32 || !adminPathPattern.MatchString(value) {
		return fmt.Errorf("server.admin_path must be 2-32 lowercase letters, numbers, or internal hyphens")
	}
	if value == "administration" {
		return nil
	}
	reserved := map[string]struct{}{
		"api": {}, "health": {}, "healthz": {}, "metrics": {}, "version": {}, ".well-known": {},
		"about": {}, "privacy": {}, "contact": {}, "help": {}, "terms": {}, "preferences": {},
		"docs": {}, "auth": {}, "security": {}, "static": {}, "assets": {},
	}
	if _, exists := reserved[value]; exists {
		return fmt.Errorf("server.admin_path %q conflicts with an existing server route", value)
	}
	return nil
}

func validTrustedProxyEntry(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if _, address, err := net.ParseCIDR(value); err == nil && address != nil {
		return true
	}
	if net.ParseIP(value) != nil {
		return true
	}
	name := strings.TrimSuffix(value, ".")
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func loadFromFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	original := append([]byte(nil), data...)
	data, databaseChanged, err := moveLegacyDatabaseSettings(data)
	if err != nil {
		return fmt.Errorf("migrate legacy database settings: %w", err)
	}
	if databaseChanged {
		writePath, resolveErr := resolvePathForWrite(path)
		if resolveErr != nil {
			return fmt.Errorf("resolve config path for database migration: %w", resolveErr)
		}
		if migrateErr := migrateConfigFileInPlaceFn(writePath, original, data); migrateErr != nil {
			if !isReadOnlyConfigDirectoryError(migrateErr) {
				return migrateErr
			}
			log.Printf("WARN: configuration file %s is read-only; using legacy database settings for this run", path)
			data = original
		}
	}
	canonicalData, canonicalChanged, err := moveLegacyCanonicalPaths(data)
	if err != nil {
		return fmt.Errorf("migrate legacy canonical configuration paths: %w", err)
	}
	if canonicalChanged {
		writePath, resolveErr := resolvePathForWrite(path)
		if resolveErr != nil {
			return fmt.Errorf("resolve config path for canonical migration: %w", resolveErr)
		}
		if migrateErr := migrateConfigFileInPlaceFn(writePath, data, canonicalData); migrateErr != nil {
			if !isReadOnlyConfigDirectoryError(migrateErr) {
				return migrateErr
			}
			warnLegacyCanonicalConfigPath(path)
		} else {
			data = canonicalData
		}
	}
	data, _, err = moveLegacySchedulerSetting(data)
	if err != nil {
		return fmt.Errorf("migrate legacy scheduler setting: %w", err)
	}
	data, err = decodeCanonicalConfigPaths(data)
	if err != nil {
		return fmt.Errorf("decode canonical configuration paths: %w", err)
	}
	lower := &Config{}
	lower.Server.Privacy = clonePrivacyConfig(cfg.Server.Privacy)
	data, err = sanitizePrivacyLayer(data, lower.Server.Privacy, filepath.Base(path))
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return err
	}
	return fallbackInvalidPrivacySettings(cfg, lower, filepath.Base(path))
}

func moveLegacySchedulerSetting(data []byte) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data, false, nil
	}
	root := document.Content[0]
	legacyIndex, serverIndex := -1, -1
	for index := 0; index+1 < len(root.Content); index += 2 {
		switch root.Content[index].Value {
		case "scheduler":
			legacyIndex = index
		case "server":
			serverIndex = index
		}
	}
	if legacyIndex < 0 {
		return data, false, nil
	}
	var server *yaml.Node
	if serverIndex >= 0 {
		server = root.Content[serverIndex+1]
		if server.Kind != yaml.MappingNode {
			return nil, false, fmt.Errorf("server config must be a mapping")
		}
	} else {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	hasScheduler := false
	for index := 0; index+1 < len(server.Content); index += 2 {
		if server.Content[index].Value == "scheduler" {
			hasScheduler = true
			break
		}
	}
	if !hasScheduler {
		server.Content = append(server.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "scheduler"}, root.Content[legacyIndex+1])
	}
	root.Content = append(root.Content[:legacyIndex], root.Content[legacyIndex+2:]...)
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return nil, false, err
	}
	if err := encoder.Close(); err != nil {
		return nil, false, err
	}
	return output.Bytes(), true, nil
}

func defaultEmailAddress(localPart, fqdn string) string {
	fqdn = strings.TrimSpace(fqdn)
	if fqdn == "" || net.ParseIP(fqdn) != nil {
		return ""
	}
	return localPart + "@" + fqdn
}

func (cfg *Config) normalizeClusterConfig() error {
	if !clusterNodeIDPattern.MatchString(cfg.Cluster.NodeID) {
		id, host, err := defaultClusterNodeIdentity()
		if err != nil {
			return err
		}
		cfg.Cluster.NodeID = id
		if strings.TrimSpace(cfg.Cluster.DisplayName) == "" {
			cfg.Cluster.DisplayName = host
		}
	}
	if strings.TrimSpace(cfg.Cluster.DisplayName) == "" {
		cfg.Cluster.DisplayName = cfg.Cluster.NodeID
	}
	if strings.TrimSpace(cfg.Cluster.PublicURL) == "" && IsValidFQDN(cfg.Server.FQDN) {
		cfg.Cluster.PublicURL = "https://" + strings.TrimSuffix(strings.ToLower(cfg.Server.FQDN), ".")
	}
	if cfg.Cluster.PruneAfter == "" {
		cfg.Cluster.PruneAfter = defaultClusterPruneAfter
	} else if _, err := parseClusterPruneAfter(cfg.Cluster.PruneAfter); err != nil {
		log.Printf("WARN: invalid cluster.prune_after; using %s", defaultClusterPruneAfter)
		cfg.Cluster.PruneAfter = defaultClusterPruneAfter
	}
	return nil
}

func defaultClusterNodeIdentity() (string, string, error) {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	label := strings.ToLower(strings.SplitN(host, ".", 2)[0])
	if clusterNodeIDPattern.MatchString(label) {
		return label, host, nil
	}
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", "", fmt.Errorf("generate cluster node ID: %w", err)
	}
	return fmt.Sprintf("node-%x", random[:]), host, nil
}

func parseClusterPruneAfter(value string) (time.Duration, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "0" {
		return 0, nil
	}
	if value == "" {
		return 0, fmt.Errorf("cluster prune threshold is empty")
	}
	if _, err := strconv.Atoi(value); err == nil {
		value += "h"
	} else if strings.HasSuffix(value, "d") {
		count, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || count < 1 || count > 100000 {
			return 0, fmt.Errorf("cluster prune threshold is invalid")
		}
		return time.Duration(count) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Minute {
		return 0, fmt.Errorf("cluster prune threshold must be zero or at least one minute")
	}
	return duration, nil
}

func ParseClusterPruneAfter(value string) (time.Duration, error) {
	return parseClusterPruneAfter(value)
}

func (cfg *Config) setDefaults() error {
	cfg.Tor = TorConfig{Enabled: true, AllowUserPreference: true}
	cfg.Limit.setDefaults()
	cfg.Features.CustomDomains.setDefaults()
	if cfg.Server.Auth.PasswordResetTTL == "" {
		cfg.Server.Auth.PasswordResetTTL = "1h"
	}
	if cfg.Server.Auth.PartialSessionTTL == "" {
		cfg.Server.Auth.PartialSessionTTL = "5m"
	}
	cfg.Server.Auth.Allow2FA = true
	if cfg.Data.CVE.Source == "" {
		cfg.Data.CVE.Source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if cfg.Data.Trivy.Source == "" {
		cfg.Data.Trivy.Source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if strings.TrimSpace(cfg.CLI.BinaryDownload.Dir) == "" {
		cfg.CLI.BinaryDownload.Dir = filepath.Join(cfg.DataDir, "cli")
	}
	defaultPort, err := randomAvailablePort()
	if err != nil {
		return fmt.Errorf("select default server port: %w", err)
	}
	cfg.Server.Address = "0.0.0.0"
	cfg.Server.Port = defaultPort
	cfg.Server.URLDetection = URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true}
	cfg.Server.Mode = "production"
	cfg.Server.Debug = false
	cfg.Server.SSL.MinVersion = "TLS1.2"
	cfg.Server.Cache = CacheConfig{
		Type: "memory", Host: "localhost", Port: 6379, TLSSkipVerify: true,
		PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: ProjectName + ":",
		TTL: "1h", ClusterNodes: []string{},
	}
	cfg.Server.SSL.LetsEncrypt.Challenge = "http-01"
	cfg.Server.TrustedProxies.ClientIPHeader = "auto"
	cfg.Server.GeoIP = GeoIPConfig{DenyCountries: []string{}, AllowCountries: []string{}, Presets: map[string][]string{}}
	cfg.Server.I2P = DefaultI2PConfig()
	cfg.Server.I2P.Enabled = isApplicationContainer()
	cfg.Server.Security.Blocklists = BlocklistConfig{Enabled: true, AutoUpdate: true, ExtraSources: []BlocklistSourceConfig{}, Action: "reject", LogBlocked: true}
	cfg.Server.Security.IPBlock = IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1h", MaxDuration: "168h"}
	cfg.Server.Security.AccountLockout = AccountLockoutConfig{
		SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m",
		HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h",
		PermanentLockAttempts: 15, PermanentLockWindow: "24h",
	}
	if cfg.Server.Security.Password.MinLength == 0 {
		cfg.Server.Security.Password.MinLength = 8
	}
	if cfg.Server.Security.MFA.Methods == nil {
		cfg.Server.Security.MFA.Methods = []string{"totp", "passkey"}
	}

	cfg.Server.FQDN = detectFQDN()
	if err := cfg.normalizeClusterConfig(); err != nil {
		return err
	}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Update.Branch = "stable"
	cfg.Web.LLMS.IncludeEndpoints = true
	cfg.Server.Users = UsersConfig{Enabled: false, UsernameBlocklistExtra: []string{}, Roles: UserRolesConfig{
		Available: []string{"admin", "moderator", "user"}, Default: "user", Permissions: map[string][]string{},
	}, Registration: RegistrationConfig{
		Mode: "open", RequireEmailVerification: true,
		AllowedDomains: []string{}, BlockedDomains: []string{}, InviteExpiration: "7d",
	}}
	if cfg.Server.Auth.OIDC.Providers == nil {
		cfg.Server.Auth.OIDC.Providers = OIDCProviders{}
	}
	if cfg.Server.Auth.LDAP.Providers == nil {
		cfg.Server.Auth.LDAP.Providers = LDAPProviders{}
	}
	if cfg.Server.Auth.SAML.Providers == nil {
		cfg.Server.Auth.SAML.Providers = SAMLProviders{}
	}
	cfg.Server.BaseURL = "/"
	cfg.Server.I18N = I18NConfig{
		DefaultLanguage:    "en",
		AvailableLanguages: commonI18n.LanguageCodes(),
	}
	cfg.Server.Healthz.Root.Enabled = false
	cfg.Server.Pages.Contact = PublicContactConfig{Enabled: true, Captcha: "simple", SuccessMessage: "Thank you for your report.", Antispam: ContactAntispamConfig{Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24, ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24}}
	cfg.Server.Security.Reports.RetentionDays = 365
	cfg.Server.Backup.Retention = BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "10%"}
	cfg.Server.Restore = RestoreConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000, MaxFileSize: "512M", MaxRatio: 100}
	cfg.Server.Privacy = PrivacyConfig{
		Data: PrivacyDataConfig{StoredOnServer: true, Sharing: []PrivacySharingConfig{
			{Condition: "analytics", When: "Tracking is configured and the visitor consents", Data: "Page views, browser type, and country derived from the client IP"},
			{Condition: "email", When: "SMTP is configured for sending email", Data: "Email address and message content"},
			{Condition: "user_initiated", When: "The user explicitly shares content", Data: "Information the user chooses to share"},
		}},
		Retention: PrivacyRetentionConfig{Period: "Account data is retained while your account is active. Upon account deletion, personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.", ExportEnabled: true, DeletionEnabled: true},
		Consent: PrivacyConsentConfig{
			ShowUntilAcknowledged: true,
			Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
			MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
			Policy:                PrivacyConsentPolicy{Text: "Privacy Policy", URL: "/server/privacy", Version: "1"},
			Buttons:               PrivacyConsentButtons{Decline: "Decline", Accept: "I Agree"},
			ShowPreferences:       true,
			PreferencesText:       "Manage Preferences",
		},
		Cookies:    PrivacyCookieConfig{PreferencesEnabled: true, AnalyticsEnabled: true},
		ThirdParty: PrivacyThirdPartyConfig{Services: []PrivacyServiceConfig{}},
	}

	cfg.Server.Branding.Title = "Cassocial"
	cfg.Server.Branding.Tagline = LocalizedText{}
	cfg.Server.Branding.Description = LocalizedText{}
	cfg.Server.SEO.Keywords = []string{}

	cfg.Server.User = currentUsername()
	cfg.Server.Group = currentGroupname()
	cfg.Server.PIDFile = true
	cfg.Server.Daemonize = false
	cfg.Server.Admin.Email = defaultEmailAddress("admin", cfg.Server.FQDN)
	cfg.Server.Contact.Security.Email = defaultEmailAddress("security", cfg.Server.FQDN)

	cfg.Database.Driver = "sqlite"
	cfg.Database.Name = filepath.Join(cfg.DataDir, "db", "server.db")
	cfg.Database.MaxConns = 10
	cfg.Database.MaxIdleConns = 5
	cfg.Server.Database = cfg.Database

	cfg.Logging.Level = "info"
	cfg.Logging.Format = "text"

	cfg.SSL.Enabled = false
	cfg.SSL.LetsEncrypt = false

	cfg.Email.Enabled = false
	cfg.Email.Port = 587
	cfg.Email.TLS = true
	cfg.Email.TLSMode = "auto"
	cfg.Email.FromName = cfg.Server.Branding.Title
	cfg.Email.From = defaultEmailAddress("no-reply", cfg.Server.FQDN)
	cfg.Server.Notifications.Email.SMTP.Port = 587
	cfg.Server.Notifications.Email.SMTP.TLS = "auto"
	cfg.Server.Notifications.WebUI.Position = "top-right"
	cfg.Server.Notifications.WebUI.Duration = 3
	cfg.Server.Notifications.WebUI.WarningDuration = 5
	cfg.Server.Notifications.Email.From.Name = cfg.Server.Branding.Title
	cfg.Server.Notifications.Email.From.Email = defaultEmailAddress("no-reply", cfg.Server.FQDN)
	defaultEmailEvents := map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true, "login_alert": true,
		"security_alert": true, "scheduler_error": true, "password_changed": true, "token_regenerated": true,
		"update_available": false, "update_installed": true, "update_failed": true, "update_staged": true,
		"breach_notification": true, "breach_admin_alert": false,
	}
	if cfg.Server.Notifications.Email.Events == nil {
		cfg.Server.Notifications.Email.Events = make(map[string]bool, len(defaultEmailEvents))
	}
	for event, enabled := range defaultEmailEvents {
		if _, ok := cfg.Server.Notifications.Email.Events[event]; !ok {
			cfg.Server.Notifications.Email.Events[event] = enabled
		}
	}

	cfg.Server.Maintenance = MaintenanceConfig{
		SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "30s", MaxAttempts: 0},
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
		Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
	}
	cfg.Server.Scheduler = SchedulerConfig{Timezone: "America/New_York", CatchUpWindow: "1h", Tasks: defaultSchedulerTasks()}

	cfg.RateLimit.Read = RateLimitRule{Requests: 120, Window: 60}
	cfg.RateLimit.Write = RateLimitRule{Requests: 10, Window: 60}
	cfg.RateLimit.Health = RateLimitRule{Requests: 120, Window: 60}
	cfg.RateLimit.Strict = RateLimitRule{Requests: 10, Window: 900}
	cfg.RateLimit.AuthFailures = RateLimitRule{Requests: 5, Window: 900}
	cfg.RateLimit.AuthFailures.PrefixRequests = 20
	cfg.RateLimit.AuthFailures.GlobalRequests = 1000
	cfg.RateLimit.FileUpload = RateLimitRule{Requests: 10, Window: 3600}
	cfg.RateLimit.GlobalBurst = 240
	cfg.RateLimit.Auth = RateLimitAuthConfig{
		Login:         RateLimitRule{Requests: 5, Window: 900},
		PasswordReset: RateLimitRule{Requests: 3, Window: 3600},
		Registration:  RateLimitRule{Requests: 5, Window: 3600},
	}
	cfg.Limit.SetRateLimitSettings(cfg.RateLimit)

	cfg.Web.UI.Theme = "dark"
	cfg.Web.CORS = "*"
	cfg.Web.Announcements.Enabled = true
	cfg.Web.Reports = WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10}
	cfg.Web.CSP = WebCSPConfig{Enabled: true, ReportsEnabled: true, ReportsSampleRate: 1}
	cfg.Web.HSTS = WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000}
	cfg.Web.Headers.NEL.SampleRate = 1
	cfg.Web.Security = WebSecurityConfig{
		ReportURL:  "https://github.com/webappsgo/cassocial/security/advisories/new",
		Keyservers: []string{"keys.openpgp.org"},
		Policy:     "",
	}
	cfg.Web.CSRF = WebCSRFConfig{
		Enabled:     true,
		TokenLength: 32,
		CookieName:  "csrf_token",
		HeaderName:  "X-CSRF-Token",
		Secure:      "auto",
		ExemptPaths: []string{},
	}

	cfg.Cassocial.SiteName = "Cassocial"
	cfg.Cassocial.SiteDescription = ProjectDescription
	cfg.Cassocial.MaxProfilesPerUser = 5
	cfg.Cassocial.MaxLinksPerProfile = 100

	return nil
}

func randomAvailablePort() (int, error) {
	const firstPort = 64000
	const portCount = 1000
	start, err := rand.Int(rand.Reader, big.NewInt(portCount))
	if err != nil {
		return 0, err
	}
	for offset := 0; offset < portCount; offset++ {
		port := firstPort + (int(start.Int64())+offset)%portCount
		listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		if closeErr := listener.Close(); closeErr != nil {
			return 0, closeErr
		}
		return port, nil
	}
	return 0, fmt.Errorf("no available port in %d-%d", firstPort, firstPort+portCount-1)
}

// defaultSchedulerTasks returns the PART 19 schedules and per-task run limits.
func defaultSchedulerTasks() map[string]SchedulerTaskConfig {
	tasks := map[string]SchedulerTaskConfig{
		"ssl_renewal":                {Enabled: true, Schedule: "0 3 * * *"},
		"geoip_update":               {Enabled: true, Schedule: "0 3 * * 0"},
		"blocklist_update":           {Enabled: true, Schedule: "0 4 * * *", RetryOnFail: true, RetryDelay: "1h"},
		"security_cleanup":           {Enabled: true, Schedule: "30 3 * * *"},
		"keyserver_retry":            {Enabled: true, Schedule: "@every 15m"},
		"cve_update":                 {Enabled: true, Schedule: "0 5 * * *", RetryOnFail: true, RetryDelay: "1h"},
		"update_check":               {Enabled: true, Schedule: "0 6 * * *"},
		"session_cleanup":            {Enabled: true, Schedule: "@every 15m"},
		"ip_block_cleanup":           {Enabled: true, Schedule: "@every 1m"},
		"public_ip_refresh":          {Enabled: true, Schedule: "@every 12h"},
		"custom_domain_ssl_renewal":  {Enabled: true, Schedule: "0 4 * * *"},
		"custom_domain_verification": {Enabled: true, Schedule: "*/15 * * * *"},
		"custom_domain_cleanup":      {Enabled: true, Schedule: "0 5 * * *"},
		"token_cleanup":              {Enabled: true, Schedule: "@every 15m"},
		"log_rotation":               {Enabled: true, Schedule: "0 0 * * *"},
		"backup_daily":               {Enabled: true, Schedule: "0 2 * * *"},
		"backup_hourly":              {Enabled: false, Schedule: "@hourly"},
		"healthcheck_self":           {Enabled: true, Schedule: "@every 5m"},
		"health_probe":               {Enabled: true, Schedule: "@every 30s"},
		"tor_health":                 {Enabled: true, Schedule: "@every 10m"},
		"i2p_health":                 {Enabled: true, Schedule: "@every 10m"},
		"cluster_heartbeat":          {Enabled: true, Schedule: "@every 30s"},
	}
	for name, task := range tasks {
		task.Timeout = "1h"
		tasks[name] = task
	}
	return tasks
}

var unresolvedFQDNWarning sync.Once
var invalidFQDNWarning sync.Once

// DetectPublicHost resolves a safe host for startup URLs without consulting
// the informational server.fqdn setting.
func DetectPublicHost() string {
	return detectFQDN()
}

// DetectPublicHostForMode resolves a safe startup host using the active mode.
func DetectPublicHostForMode(mode string) string {
	return detectFQDNForMode(mode, ProjectName)
}

// detectFQDN resolves an operator domain, hostname, or globally routable address.
func detectFQDN() string {
	mode := strings.TrimSpace(os.Getenv("MODE"))
	if mode == "" {
		mode = "production"
	}
	return detectFQDNForMode(mode, ProjectName)
}

func detectFQDNForMode(mode, projectName string) string {
	warnInvalidFQDNForMode(os.Getenv("DOMAIN"), mode, projectName, &invalidFQDNWarning)
	host, _ := os.Hostname()
	addresses, _ := net.InterfaceAddrs()
	value := resolveFQDNForMode(os.Getenv("DOMAIN"), host, os.Getenv("HOSTNAME"), addresses, mode, projectName)
	if value == "" {
		unresolvedFQDNWarning.Do(func() {
			log.Printf("WARN: server FQDN could not be resolved; set DOMAIN to configure public URLs")
		})
	}
	return value
}

func invalidFQDNEntries(domain string) []string {
	return invalidFQDNEntriesForMode(domain, "production", ProjectName)
}

func invalidFQDNEntriesForMode(domain, mode, projectName string) []string {
	var invalid []string
	for _, raw := range strings.Split(domain, ",") {
		candidate, _, err := NormalizeDomainEntry(raw)
		if strings.TrimSpace(raw) != "" && (err != nil || !validDetectedFQDNForMode(candidate, mode, projectName, true)) {
			invalid = append(invalid, strings.TrimSpace(raw))
		}
	}
	return invalid
}

func warnInvalidFQDN(domain string, warning *sync.Once) {
	warnInvalidFQDNForMode(domain, "production", ProjectName, warning)
}

func warnInvalidFQDNForMode(domain, mode, projectName string, warning *sync.Once) {
	if len(invalidFQDNEntriesForMode(domain, mode, projectName)) == 0 || warning == nil {
		return
	}
	warning.Do(func() {
		log.Printf("WARN: invalid DOMAIN entries were ignored")
	})
}

func resolveFQDN(domain, hostname, environmentHostname string, addresses []net.Addr) string {
	return resolveFQDNForMode(domain, hostname, environmentHostname, addresses, "production", ProjectName)
}

func resolveFQDNForMode(domain, hostname, environmentHostname string, addresses []net.Addr, mode, projectName string) string {
	for _, candidate := range NormalizeDomainList(domain) {
		if validDetectedFQDNForMode(candidate, mode, projectName, true) {
			return candidate
		}
	}
	for _, candidate := range []string{hostname, environmentHostname} {
		candidate = strings.TrimSpace(candidate)
		if validDetectedFQDNForMode(candidate, mode, projectName, false) {
			return candidate
		}
	}
	var cachedIPv6, cachedIPv4 []string
	for _, ip := range DiscoveredPublicIPs() {
		if ip.To4() == nil {
			cachedIPv6 = append(cachedIPv6, ip.String())
		} else {
			cachedIPv4 = append(cachedIPv4, ip.String())
		}
	}
	if len(cachedIPv6) > 0 {
		return cachedIPv6[0]
	}
	if len(cachedIPv4) > 0 {
		return cachedIPv4[0]
	}
	var ipv6 []string
	for _, address := range addresses {
		var ip netip.Addr
		var ok bool
		switch typed := address.(type) {
		case *net.IPNet:
			ip, ok = netip.AddrFromSlice(typed.IP)
		case *net.IPAddr:
			ip, ok = netip.AddrFromSlice(typed.IP)
		default:
			ip, _ = netip.ParseAddr(address.String())
			ok = ip.IsValid()
		}
		if !ok || !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		if !netutil.IsPublicIP(ip) {
			continue
		}
		if ip.Is6() {
			ipv6 = append(ipv6, ip.String())
		}
	}
	sort.Strings(ipv6)
	if len(ipv6) > 0 {
		return ipv6[0]
	}
	return ""
}

func validDetectedFQDNForMode(value, mode, projectName string, allowProjectName bool) bool {
	project := ""
	if allowProjectName {
		project = projectName
	}
	if !IsValidFQDNForMode(value, mode, project) {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(value, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	for _, suffix := range []string{".onion", ".i2p", ".exit"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// currentUsername returns the current OS username, or "" if it cannot be determined.
func currentUsername() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// currentGroupname returns the current OS primary group name, or "" if it cannot be determined.
func currentGroupname() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		return ""
	}
	return g.Name
}

func (cfg *Config) loadFromEnv() {
	// Runtime variables (always checked) — see AI.md PART 5 Environment Variables
	if port := os.Getenv("PORT"); port != "" {
		parts := strings.Split(strings.TrimSpace(port), ",")
		if len(parts) == 1 || len(parts) == 2 {
			httpPort, httpErr := strconv.Atoi(strings.TrimSpace(parts[0]))
			if httpErr == nil && httpPort >= 1 && httpPort <= 65535 {
				httpsPort := 0
				portPair := false
				valid := true
				if len(parts) == 2 {
					httpsPort, httpErr = strconv.Atoi(strings.TrimSpace(parts[1]))
					valid = httpErr == nil && httpsPort >= 1 && httpsPort <= 65535 && httpsPort != httpPort
					portPair = valid
				}
				if valid {
					cfg.Server.Port = httpPort
					cfg.Server.HTTPSPort = httpsPort
					cfg.Server.PortPair = portPair
				} else {
					log.Printf("WARN: invalid PORT HTTP,HTTPS pair; retaining configured ports")
				}
			} else {
				log.Printf("WARN: invalid PORT value; retaining configured ports")
			}
		} else {
			log.Printf("WARN: invalid PORT value; retaining configured ports")
		}
	}
	if listen := os.Getenv("LISTEN"); listen != "" {
		cfg.Server.Address = listen
	}
	if modeVal := os.Getenv("MODE"); modeVal != "" {
		cfg.Server.Mode = modeVal
	}
	// DOMAIN uses its first valid comma-separated hostname as the configured primary.
	if domain := resolveFQDNForMode(os.Getenv("DOMAIN"), "", "", nil, cfg.Server.Mode, ProjectName); domain != "" {
		cfg.Server.FQDN = domain
	}
	// Debug: explicit DEBUG env var wins; otherwise MODE=debug expands to debug on.
	if debug := os.Getenv("DEBUG"); debug != "" {
		if val, err := ParseBool(debug, cfg.Server.Debug); err == nil {
			cfg.Server.Debug = val
		}
	} else if strings.EqualFold(os.Getenv("MODE"), "debug") {
		cfg.Server.Debug = true
	}

}

// seedInitOnlyEnvironment applies first-run environment settings before the
// generated configuration is persisted. These values are never reloaded later.
func (cfg *Config) seedInitOnlyEnvironment() error {
	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		ignored := make([]string, 0, 8)
		for _, name := range []string{"DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
			if os.Getenv(name) != "" {
				ignored = append(ignored, name)
			}
		}
		if len(ignored) != 0 {
			log.Printf("WARN: ignoring %s because DATABASE_URL takes precedence", strings.Join(ignored, ", "))
		}
		lowerURL := strings.ToLower(databaseURL)
		isSQLServer := applySQLServerConnection(&cfg.Database, databaseURL) || looksLikeSQLServerNative(databaseURL) || strings.HasPrefix(lowerURL, "sqlserver://") || strings.HasPrefix(lowerURL, "mssql://")
		if parsed, err := url.Parse(databaseURL); err == nil && !isSQLServer {
			switch strings.ToLower(parsed.Scheme) {
			case "postgres", "postgresql", "pgx":
				cfg.Database.Driver = "pgx"
			case "mysql", "mariadb":
				cfg.Database.Driver = "mysql"
			case "file", "sqlite", "sqlite3":
				cfg.Database.Driver = "sqlite"
			case "libsql":
				cfg.Database.Driver = "libsql"
			case "https", "http":
				query := parsed.Query()
				for key := range query {
					switch strings.ToLower(key) {
					case "authtoken", "auth_token", "jwt":
						cfg.Database.Driver = "libsql"
					}
				}
			default:
				log.Printf("ERROR: DATABASE_URL uses an unsupported scheme; the database connection will be rejected")
			}
		}
		if databaseURLHasCredentials(databaseURL) {
			if cfg.SecretsUnreadable {
				log.Printf("WARN: ignoring credential-bearing DATABASE_URL because secrets.yml is unreadable")
				if isSQLServer {
					cfg.Database.Password = ""
				}
			} else {
				if err := saveDatabaseURLSecret(cfg.ConfigDir, databaseURL); err != nil {
					return fmt.Errorf("save first-run database URL secret: %w", err)
				}
				cfg.Database.SecretURL = databaseURL
				if isSQLServer {
					cfg.Database.Password = ""
				}
			}
		} else {
			cfg.Database.URL = databaseURL
		}
	}
	if os.Getenv("DATABASE_URL") == "" {
		if err := cfg.seedSeparateDatabaseEnvironment(); err != nil {
			return err
		}
	}
	if title := os.Getenv("APPLICATION_NAME"); title != "" {
		cfg.Server.Branding.Title = title
	}
	if tagline := os.Getenv("APPLICATION_TAGLINE"); tagline != "" {
		cfg.Server.Branding.Tagline = LocalizedText{Scalar: tagline}
	}
	if enabled := os.Getenv("I2P_ENABLED"); enabled != "" {
		if value, err := ParseBool(enabled, cfg.Server.I2P.Enabled); err == nil {
			cfg.Server.I2P.Enabled = value
		} else {
			log.Printf("WARN: invalid I2P_ENABLED value %q; keeping configured setting", enabled)
		}
	}
	smtp := &cfg.Server.Notifications.Email.SMTP
	from := &cfg.Server.Notifications.Email.From
	if host := os.Getenv("SMTP_HOST"); host != "" {
		smtp.Host = host
	}
	if port := os.Getenv("SMTP_PORT"); port != "" {
		if value, err := strconv.Atoi(port); err == nil && value >= 1 && value <= 65535 {
			smtp.Port = value
		} else {
			log.Printf("WARN: invalid SMTP_PORT value; retaining configured port")
		}
	}
	if username := os.Getenv("SMTP_USERNAME"); username != "" {
		smtp.Username = username
	}
	if password := os.Getenv("SMTP_PASSWORD"); password != "" {
		if cfg.SecretsUnreadable {
			log.Printf("WARN: ignoring SMTP_PASSWORD because secrets.yml is unreadable")
		} else {
			if err := saveSMTPSecret(cfg.ConfigDir, password); err != nil {
				return fmt.Errorf("save first-run SMTP password: %w", err)
			}
		}
		smtp.Password = ""
	}
	if name := os.Getenv("SMTP_FROM_NAME"); name != "" {
		from.Name = name
	}
	if address := os.Getenv("SMTP_FROM_EMAIL"); address != "" {
		from.Email = address
	}
	if mode := os.Getenv("SMTP_TLS"); mode != "" {
		smtp.TLS = strings.ToLower(mode)
	}
	cfg.Server.Database = cfg.Database
	if err := cfg.seedCacheEnvironment(); err != nil {
		return err
	}
	return nil
}

func (cfg *Config) seedSeparateDatabaseEnvironment() error {
	variables := []string{"DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"}
	configured := false
	for _, name := range variables {
		configured = configured || os.Getenv(name) != ""
	}
	if !configured {
		return nil
	}
	driverValue := strings.TrimSpace(os.Getenv("DB_TYPE"))
	legacyDriver := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if driverValue == "" {
		driverValue = legacyDriver
	} else if legacyDriver != "" && !strings.EqualFold(driverValue, legacyDriver) {
		log.Printf("WARN: ignoring DATABASE_DRIVER because DB_TYPE takes precedence")
	}
	driverAliases := map[string]string{
		"sqlite": "sqlite", "sqlite2": "sqlite", "sqlite3": "sqlite",
		"postgres": "pgx", "pgsql": "pgx", "postgresql": "pgx", "pgx": "pgx",
		"mysql": "mysql", "mariadb": "mysql",
		"libsql": "libsql", "turso": "libsql",
		"mssql": "mssql",
	}
	driver := strings.ToLower(driverValue)
	if driver != "" {
		canonical, ok := driverAliases[driver]
		if !ok {
			return fmt.Errorf("unsupported DB_TYPE value; use sqlite, postgres, mysql, mssql, or libsql")
		}
		driver = canonical
	}
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if driver == "" && (strings.HasPrefix(strings.ToLower(host), "file:") || filepath.IsAbs(host)) {
		driver = "sqlite"
	}
	if driver == "" {
		return fmt.Errorf("DB_HOST requires DB_TYPE; use the URL form or specify the driver's type")
	}
	cfg.Database.Driver = driver
	cfg.Database.Host = host
	cfg.Database.Name = strings.TrimSpace(os.Getenv("DB_NAME"))
	cfg.Database.User = os.Getenv("DB_USER")
	if portText := strings.TrimSpace(os.Getenv("DB_PORT")); portText != "" {
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid DB_PORT; expected a port from 1 to 65535")
		}
		cfg.Database.Port = port
	}
	if driver == "sqlite" {
		if host != "" {
			cfg.Database.URL = host
		}
	} else if driver == "libsql" && host != "" {
		authority := host
		if cfg.Database.Port > 0 {
			authority = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(cfg.Database.Port))
		} else if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && strings.Contains(ip.String(), ":") {
			authority = "[" + ip.String() + "]"
		}
		cfg.Database.URL = (&url.URL{Scheme: "libsql", Host: authority}).String()
	}
	if password := os.Getenv("DB_PASSWORD"); password != "" && driver != "libsql" {
		if cfg.SecretsUnreadable {
			log.Printf("WARN: ignoring DB_PASSWORD because secrets.yml is unreadable")
		} else {
			if err := saveDatabasePasswordSecret(cfg.ConfigDir, password); err != nil {
				return fmt.Errorf("save first-run database password: %w", err)
			}
			cfg.Database.Password = password
		}
	}
	if token := os.Getenv("DB_TOKEN"); token != "" && driver == "libsql" {
		if cfg.SecretsUnreadable {
			log.Printf("WARN: ignoring DB_TOKEN because secrets.yml is unreadable")
		} else {
			if err := saveDatabaseTokenSecret(cfg.ConfigDir, token); err != nil {
				return fmt.Errorf("save first-run database token: %w", err)
			}
			cfg.Database.Token = token
		}
	}
	cfg.Server.Database = cfg.Database
	return nil
}

func (cfg *Config) seedCacheEnvironment() error {
	cache := &cfg.Server.Cache
	if cacheURL := os.Getenv("CACHE_URL"); cacheURL != "" {
		if parsed, err := url.Parse(cacheURL); err == nil {
			switch strings.ToLower(parsed.Scheme) {
			case "redis", "rediss":
				cache.Type = "redis"
			case "valkey", "valkeys":
				cache.Type = "valkey"
			}
		}
		if cacheURLHasCredentials(cacheURL) {
			if cfg.SecretsUnreadable {
				log.Printf("WARN: ignoring credential-bearing CACHE_URL because secrets.yml is unreadable")
			} else if err := saveCacheSecret(cfg.ConfigDir, "url", cacheURL); err != nil {
				return fmt.Errorf("save first-run cache URL secret: %w", err)
			} else {
				cache.SecretURL = cacheURL
			}
		} else {
			cache.URL = cacheURL
		}
		return nil
	}

	if value := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE"))); value != "" {
		cache.Type = value
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_HOST")); value != "" {
		cache.Host = value
		if os.Getenv("CACHE_TYPE") == "" {
			cache.Type = "valkey"
		}
	}
	if value := os.Getenv("CACHE_PORT"); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port >= 1 && port <= 65535 {
			cache.Port = port
		} else {
			log.Printf("WARN: invalid CACHE_PORT value; retaining configured port")
		}
	}
	if value := os.Getenv("CACHE_DB"); value != "" {
		if database, err := strconv.Atoi(value); err == nil && database >= 0 {
			cache.DB = database
		} else {
			log.Printf("WARN: invalid CACHE_DB value; retaining configured database")
		}
	}
	if value := os.Getenv("CACHE_USER"); value != "" {
		cache.Username = value
	}
	if password := os.Getenv("CACHE_PASSWORD"); password != "" {
		if cfg.SecretsUnreadable {
			log.Printf("WARN: ignoring CACHE_PASSWORD because secrets.yml is unreadable")
		} else if err := saveCacheSecret(cfg.ConfigDir, "password", password); err != nil {
			return fmt.Errorf("save first-run cache password: %w", err)
		} else {
			cache.Password = password
		}
	}
	return nil
}

func warnIgnoredCacheEnvironment(cache CacheConfig) {
	ignored := make([]string, 0, 7)
	if value := os.Getenv("CACHE_URL"); value != "" {
		if value != cache.ConnectionString() {
			ignored = append(ignored, "CACHE_URL")
		}
		for _, name := range []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
			if os.Getenv(name) != "" {
				ignored = append(ignored, name)
			}
		}
	} else {
		compare := func(name, saved string) {
			if value := os.Getenv(name); value != "" && value != saved {
				ignored = append(ignored, name)
			}
		}
		compare("CACHE_TYPE", cache.Type)
		compare("CACHE_HOST", cache.Host)
		compare("CACHE_PORT", strconv.Itoa(cache.Port))
		compare("CACHE_DB", strconv.Itoa(cache.DB))
		compare("CACHE_USER", cache.Username)
		compare("CACHE_PASSWORD", cache.Password)
	}
	if len(ignored) != 0 {
		sort.Strings(ignored)
		log.Printf("WARN: ignoring %s because the saved cache connection is authoritative", strings.Join(ignored, ", "))
	}
}

func databaseURLHasCredentials(value string) bool {
	if looksLikeSQLServerNative(value) {
		fields, err := parseSQLServerNative(value)
		if err != nil {
			return regexp.MustCompile(`(?i)(?:^|;)\s*(?:password|pwd)\s*=`).MatchString(value)
		}
		if valueField(fields, "password", "pwd") != "" {
			return true
		}
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		if _, hasPassword := parsed.User.Password(); hasPassword {
			return true
		}
	}
	for key, values := range parsed.Query() {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			for _, credential := range values {
				if credential != "" {
					return true
				}
			}
		}
	}
	return false
}

func cacheURLHasCredentials(value string) bool {
	if databaseURLHasCredentials(value) {
		return true
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.User != nil && parsed.User.Username() != ""
}

func saveDatabaseURLSecret(configDir, value string) error {
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		return err
	}
	database := ensureNestedMap(ensureNestedMap(values, "server"), "database")
	database["url"] = value
	return writeSecretsValues(configDir, filepath.Join(configDir, "secrets.yml"), values)
}

func saveDatabaseTokenSecret(configDir, value string) error {
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		return err
	}
	database := ensureNestedMap(ensureNestedMap(values, "server"), "database")
	database["token"] = value
	return writeSecretsValues(configDir, filepath.Join(configDir, "secrets.yml"), values)
}

func saveDatabasePasswordSecret(configDir, value string) error {
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		return err
	}
	database := ensureNestedMap(ensureNestedMap(values, "server"), "database")
	database["password"] = value
	return writeSecretsValues(configDir, filepath.Join(configDir, "secrets.yml"), values)
}

func normalizeLibSQLURL(value string) (string, string, []string, bool, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", "", nil, false, err
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "libsql" && scheme != "https" && scheme != "http" {
		return value, "", nil, false, nil
	}
	query := parsed.Query()
	token := ""
	otherKeys := make(map[string]bool)
	tokenValues := make(map[string]bool)
	for key, values := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			for _, value := range values {
				if value != "" {
					tokenValues[value] = true
				}
			}
		default:
			otherKeys[safeURLQueryKey(key)] = true
		}
	}
	if len(tokenValues) > 1 {
		return "", "", nil, false, fmt.Errorf("database URL contains conflicting libSQL token parameters")
	}
	for value := range tokenValues {
		token = value
	}
	keys := make([]string, 0, len(otherKeys))
	for key := range otherKeys {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	changed := parsed.RawQuery != "" || parsed.ForceQuery
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	return parsed.String(), token, keys, changed, nil
}

func safeURLQueryKey(value string) string {
	var output strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '_' || character == '-' || character == '.' {
			output.WriteRune(character)
		} else {
			output.WriteByte('_')
		}
	}
	if output.Len() == 0 {
		return "<empty>"
	}
	return output.String()
}

func saveCacheSecret(configDir, key, value string) error {
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		return err
	}
	cache := ensureNestedMap(ensureNestedMap(values, "server"), "cache")
	cache[key] = value
	return writeSecretsValues(configDir, filepath.Join(configDir, "secrets.yml"), values)
}

func (cfg *Config) loadAndProtectCacheSecrets() error {
	values, _, err := readSecretsValues(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("read cache secrets: %w", err)
	}
	cacheSecrets := nestedMap(nestedMap(values, "server"), "cache")
	configuredPassword := cfg.Server.Cache.Password
	if secretURL, ok := cacheSecrets["url"].(string); ok && secretURL != "" {
		cfg.Server.Cache.SecretURL = secretURL
	}
	if password, ok := cacheSecrets["password"].(string); ok && password != "" && configuredPassword == "" {
		cfg.Server.Cache.Password = password
	}
	changed := false
	if cacheURLHasCredentials(cfg.Server.Cache.URL) {
		if err := saveCacheSecret(cfg.ConfigDir, "url", cfg.Server.Cache.URL); err != nil {
			return fmt.Errorf("protect cache URL in secrets file: %w", err)
		}
		cfg.Server.Cache.SecretURL = cfg.Server.Cache.URL
		cfg.Server.Cache.URL = ""
		if err := cfg.WriteConfigPath([]string{"server", "cache", "url"}, nil, true); err != nil {
			return fmt.Errorf("remove cache URL credential from its source file: %w", err)
		}
		changed = true
	} else if cfg.Server.Cache.URL != "" && cfg.Server.Cache.SecretURL != "" {
		delete(cacheSecrets, "url")
		if err := writeSecretsValues(cfg.ConfigDir, filepath.Join(cfg.ConfigDir, "secrets.yml"), values); err != nil {
			return fmt.Errorf("remove superseded cache URL secret: %w", err)
		}
		cfg.Server.Cache.SecretURL = ""
	}
	if configuredPassword != "" {
		if err := saveCacheSecret(cfg.ConfigDir, "password", configuredPassword); err != nil {
			return fmt.Errorf("protect cache password in secrets file: %w", err)
		}
		cfg.Server.Cache.Password = configuredPassword
		if err := cfg.WriteConfigPath([]string{"server", "cache", "password"}, nil, true); err != nil {
			return fmt.Errorf("remove cache password from its source file: %w", err)
		}
		changed = true
	}
	if changed && cfg.configSnapshot != nil {
		cfg.configSnapshot, err = cfg.MarshalCommented()
		if err != nil {
			return fmt.Errorf("snapshot protected cache configuration: %w", err)
		}
	}
	return nil
}

func (cfg *Config) loadAndProtectDatabaseURL() error {
	values, exists, err := readSecretsValues(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("read database URL secret: %w", err)
	}
	configuredPassword := cfg.Database.Password
	secretPassword := ""
	secretToken := ""
	if exists {
		if database := nestedMap(nestedMap(values, "server"), "database"); database != nil {
			secretPassword, _ = database["password"].(string)
			secretToken, _ = database["token"].(string)
			if secretURL, ok := database["url"].(string); ok && secretURL != "" {
				cfg.Database.SecretURL = secretURL
			}
		}
	}
	cfg.Database.Token = secretToken
	cfg.Server.Database.Token = secretToken
	if secretPassword != "" {
		cfg.Database.Password = secretPassword
		cfg.Server.Database.Password = secretPassword
	} else if configuredPassword != "" {
		database := ensureNestedMap(ensureNestedMap(values, "server"), "database")
		database["password"] = configuredPassword
		if err := writeSecretsValues(cfg.ConfigDir, filepath.Join(cfg.ConfigDir, "secrets.yml"), values); err != nil {
			return fmt.Errorf("protect database password in secrets file: %w", err)
		}
		cfg.Database.Password = configuredPassword
		cfg.Server.Database.Password = configuredPassword
	}
	if configuredPassword != "" {
		for _, path := range [][]string{{"server", "database", "password"}, {"database", "password"}} {
			if err := cfg.WriteConfigPath(path, nil, true); err != nil {
				return fmt.Errorf("remove migrated database password from its source file: %w", err)
			}
		}
	}
	candidateURL := cfg.Database.SecretURL
	if candidateURL == "" {
		candidateURL = cfg.Database.URL
	}
	if looksLikeSQLServerNative(candidateURL) || strings.HasPrefix(strings.ToLower(candidateURL), "sqlserver://") || strings.HasPrefix(strings.ToLower(candidateURL), "mssql://") {
		applySQLServerConnection(&cfg.Database, candidateURL)
		cfg.Database.Password = ""
		cfg.Server.Database = cfg.Database
	}
	if strings.EqualFold(cfg.Database.Driver, "libsql") || strings.EqualFold(cfg.Database.Driver, "turso") {
		candidateURL := cfg.Database.URL
		if candidateURL == "" {
			candidateURL = cfg.Database.SecretURL
		}
		cleanURL, urlToken, ignoredKeys, changed, normalizeErr := normalizeLibSQLURL(candidateURL)
		if normalizeErr != nil {
			return fmt.Errorf("normalize libSQL database URL: %w", normalizeErr)
		}
		if len(ignoredKeys) != 0 {
			log.Printf("WARN: removing unsupported libSQL database URL query keys from server.database.url: %s", strings.Join(ignoredKeys, ", "))
		}
		if urlToken != "" {
			if cfg.Database.Token == "" {
				cfg.Database.Token = urlToken
			} else if cfg.Database.Token != urlToken {
				log.Printf("WARN: database URL token conflicts with secrets.yml database.token; ignoring URL token")
			}
		}
		cfg.Server.Database.Token = cfg.Database.Token
		if changed {
			database := ensureNestedMap(ensureNestedMap(values, "server"), "database")
			if cfg.Database.Token != "" {
				database["token"] = cfg.Database.Token
			}
			if cfg.Database.SecretURL != "" {
				database["url"] = cleanURL
				cfg.Database.SecretURL = cleanURL
			} else {
				cfg.Database.URL = cleanURL
				if err := cfg.WriteConfigPath([]string{"server", "database", "url"}, cleanURL, false); err != nil {
					return fmt.Errorf("remove token from libSQL URL in config: %w", err)
				}
				if err := cfg.WriteConfigPath([]string{"database", "url"}, nil, true); err != nil {
					return fmt.Errorf("remove legacy libSQL URL from config: %w", err)
				}
			}
			if cfg.Database.Token != "" || cfg.Database.SecretURL != "" {
				if err := writeSecretsValues(cfg.ConfigDir, filepath.Join(cfg.ConfigDir, "secrets.yml"), values); err != nil {
					return fmt.Errorf("protect libSQL token in secrets file: %w", err)
				}
			}
		}
	}
	if cfg.Database.URL == "" || !databaseURLHasCredentials(cfg.Database.URL) {
		if cfg.configSnapshot != nil {
			cfg.configSnapshot, err = cfg.MarshalCommented()
			if err != nil {
				return fmt.Errorf("snapshot protected database configuration: %w", err)
			}
		}
		return nil
	}
	if err := saveDatabaseURLSecret(cfg.ConfigDir, cfg.Database.URL); err != nil {
		return fmt.Errorf("protect database URL in secrets file: %w", err)
	}
	cfg.Database.SecretURL = cfg.Database.URL
	cfg.Database.URL = ""
	cfg.Database.Password = ""
	for _, path := range [][]string{{"server", "database", "url"}, {"database", "url"}} {
		if err := cfg.WriteConfigPath(path, nil, true); err != nil {
			return fmt.Errorf("remove database URL credential from its source file: %w", err)
		}
	}
	cfg.Server.Database = cfg.Database
	if cfg.configSnapshot != nil {
		cfg.configSnapshot, err = cfg.MarshalCommented()
		if err != nil {
			return fmt.Errorf("snapshot protected database URL configuration: %w", err)
		}
	}
	return nil
}

// Overrides holds CLI-flag values that take precedence over environment
// variables, the config file, and defaults (see AI.md PART 5: "Flags > env >
// file > defaults"). A nil field means "flag not provided" and leaves the
// underlying config value untouched, including when the flag can express an
// explicit false (see TriBoolFlag).
type Overrides struct {
	Address    *string
	Port       *string
	Mode       *string
	BaseURL    *string
	Debug      *bool
	I2PEnabled *bool
}

// ApplyOverrides applies CLI-flag overrides on top of the already-loaded
// (file + env + defaults) configuration. This is the final, highest-priority
// layer in the precedence chain and must be called after Load returns.
func (cfg *Config) ApplyOverrides(ov Overrides) {
	if ov.Address != nil && *ov.Address != "" {
		cfg.Server.Address = *ov.Address
	}
	if ov.Port != nil && strings.TrimSpace(*ov.Port) != "" {
		if httpPort, httpsPort, portPair, err := ParseServerPorts(*ov.Port); err == nil {
			cfg.Server.Port = httpPort
			cfg.Server.HTTPSPort = httpsPort
			cfg.Server.PortPair = portPair
		}
	}
	if ov.Mode != nil && *ov.Mode != "" {
		cfg.Server.Mode = *ov.Mode
	}
	if ov.BaseURL != nil {
		cfg.Server.BaseURL = *ov.BaseURL
	}
	if ov.Debug != nil {
		// Explicit --debug or --debug=false always wins, even over a
		// config-file/env value of true.
		cfg.Server.Debug = *ov.Debug
	}
	if ov.I2PEnabled != nil {
		cfg.Server.I2P.Enabled = *ov.I2PEnabled
	}
}

func normalizeConfiguredBaseURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\") {
		return "", fmt.Errorf("server.baseurl must be an absolute URL path prefix")
	}
	for _, char := range value {
		if unicode.IsControl(char) || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789/_-.", char) {
			return "", fmt.Errorf("server.baseurl contains an invalid character")
		}
	}
	if strings.Contains(value, "..") {
		return "", fmt.Errorf("server.baseurl cannot contain path traversal")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return "", fmt.Errorf("server.baseurl cannot contain path traversal")
		}
	}
	cleaned := urlpath.Clean(value)
	if cleaned == "." || cleaned == "" {
		return "/", nil
	}
	return cleaned, nil
}

// NormalizeBaseURL validates and normalizes a server URL path prefix.
func NormalizeBaseURL(value string) (string, error) {
	return normalizeConfiguredBaseURL(value)
}

// Save writes the configuration to server.yml
func (cfg *Config) Save() error {
	if err := cfg.SaveAuthSecrets(); err != nil {
		return fmt.Errorf("save external identity secrets: %w", err)
	}
	if len(cfg.Server.SSL.LetsEncrypt.DNSCredentials) > 0 {
		updates := make(map[string]*string, len(cfg.Server.SSL.LetsEncrypt.DNSCredentials))
		for name, value := range cfg.Server.SSL.LetsEncrypt.DNSCredentials {
			copyValue := value
			updates[name] = &copyValue
		}
		if _, err := SaveDNSCredentials(cfg.ConfigDir, cfg.Server.Security.EncryptionKey, updates, false); err != nil {
			return fmt.Errorf("save DNS-01 credentials: %w", err)
		}
	}
	// Ensure config directory exists
	if err := os.MkdirAll(cfg.ConfigDir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	data, err := cfg.MarshalCommented()
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	configFile := filepath.Join(cfg.ConfigDir, "server.yml")
	configFile, err = resolvePathForWrite(configFile)
	if err != nil {
		return fmt.Errorf("resolve config file: %w", err)
	}
	if len(cfg.configSnapshot) == 0 {
		data, err = addServerConfigHeaderIfNew(configFile, data)
		if err != nil {
			return fmt.Errorf("prepare new config file: %w", err)
		}
		if err := replaceConfigFileFn(configFile, data); err != nil {
			return fmt.Errorf("failed to write config file: %w", err)
		}
	} else if err := cfg.writeConfigChanges(data); err != nil {
		return err
	}
	cfg.configSnapshot = append(cfg.configSnapshot[:0], data...)

	return nil
}

func (cfg *Config) writeConfigChanges(updated []byte) error {
	var previousValues, updatedValues map[string]any
	if err := yaml.Unmarshal(cfg.configSnapshot, &previousValues); err != nil {
		return fmt.Errorf("decode previous configuration snapshot: %w", err)
	}
	if err := yaml.Unmarshal(updated, &updatedValues); err != nil {
		return fmt.Errorf("decode updated configuration: %w", err)
	}
	changes := make([]configValueChange, 0)
	collectConfigChanges(previousValues, updatedValues, nil, &changes)
	sort.Slice(changes, func(i, j int) bool {
		return strings.Join(changes[i].path, ".") < strings.Join(changes[j].path, ".")
	})
	for _, change := range changes {
		if err := cfg.WriteConfigPath(change.path, change.value, change.remove); err != nil {
			return err
		}
	}
	return nil
}

type configValueChange struct {
	path   []string
	value  any
	remove bool
}

func collectConfigChanges(previous, updated any, path []string, changes *[]configValueChange) {
	oldMap, oldIsMap := previous.(map[string]any)
	newMap, newIsMap := updated.(map[string]any)
	if oldIsMap && newIsMap && (len(oldMap) > 0 || len(newMap) > 0) {
		keys := make(map[string]struct{}, len(oldMap)+len(newMap))
		for key := range oldMap {
			keys[key] = struct{}{}
		}
		for key := range newMap {
			keys[key] = struct{}{}
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Strings(ordered)
		for _, key := range ordered {
			oldValue, hadOld := oldMap[key]
			newValue, hasNew := newMap[key]
			childPath := append(append([]string(nil), path...), key)
			if !hadOld {
				*changes = append(*changes, configValueChange{path: childPath, value: newValue})
			} else if !hasNew {
				*changes = append(*changes, configValueChange{path: childPath, remove: true})
			} else {
				collectConfigChanges(oldValue, newValue, childPath, changes)
			}
		}
		return
	}
	if !reflect.DeepEqual(previous, updated) {
		*changes = append(*changes, configValueChange{path: path, value: updated})
	}
}

// SaveBrandingArea persists the branding settings through their current source files.
func (cfg *Config) SaveBrandingArea() error {
	return cfg.saveAreaFile(cfg.MarshalBrandingCommented)
}

// SaveWebArea writes web settings through their current source files.
func (cfg *Config) SaveWebArea() error {
	return cfg.saveAreaFile(cfg.MarshalWebCommented)
}

// SaveURLArea persists URL settings through their current source files.
func (cfg *Config) SaveURLArea() error {
	return cfg.saveAreaFile(cfg.MarshalURLCommented)
}

func (cfg *Config) saveAreaFile(marshal func() ([]byte, error)) error {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return fmt.Errorf("configuration directory is required")
	}
	if len(cfg.configSnapshot) > 0 {
		data, err := cfg.MarshalCommented()
		if err != nil {
			return fmt.Errorf("marshal configuration settings: %w", err)
		}
		if err := cfg.writeConfigChanges(data); err != nil {
			return err
		}
		cfg.configSnapshot = append(cfg.configSnapshot[:0], data...)
		return nil
	}
	data, err := marshal()
	if err != nil {
		return fmt.Errorf("marshal configuration settings: %w", err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("decode configuration settings: %w", err)
	}
	paths := make([][]string, 0)
	entries := make(map[string]any)
	var collect func([]string, any)
	collect = func(prefix []string, value any) {
		mapping, ok := value.(map[string]any)
		if !ok || len(mapping) == 0 {
			path := append([]string(nil), prefix...)
			paths = append(paths, path)
			entries[strings.Join(path, ".")] = value
			return
		}
		keys := make([]string, 0, len(mapping))
		for key := range mapping {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			collect(append(append([]string(nil), prefix...), key), mapping[key])
		}
	}
	collect(nil, values)
	sort.Slice(paths, func(i, j int) bool { return strings.Join(paths[i], ".") < strings.Join(paths[j], ".") })
	for _, path := range paths {
		if err := cfg.WriteConfigPath(path, entries[strings.Join(path, ".")], false); err != nil {
			return err
		}
	}
	return nil
}

// SaveMaintenanceArea writes maintenance settings through their current source files.
func (cfg *Config) SaveMaintenanceArea() error {
	return cfg.saveAreaFile(cfg.MarshalMaintenanceCommented)
}

func (cfg *Config) saveServerConfig() error {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return fmt.Errorf("configuration directory is required")
	}
	if err := os.MkdirAll(cfg.ConfigDir, 0755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	data, err := cfg.MarshalCommented()
	if err != nil {
		return fmt.Errorf("marshal server config: %w", err)
	}
	if len(cfg.configSnapshot) > 0 {
		if err := cfg.writeConfigChanges(data); err != nil {
			return err
		}
		cfg.configSnapshot = append(cfg.configSnapshot[:0], data...)
		return nil
	}
	path := filepath.Join(cfg.ConfigDir, "server.yml")
	path, err = resolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve server config file: %w", err)
	}
	data, err = addServerConfigHeaderIfNew(path, data)
	if err != nil {
		return fmt.Errorf("prepare server config file: %w", err)
	}
	if err := replaceConfigFileFn(path, data); err != nil {
		return fmt.Errorf("write server config: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("protect server config: %w", err)
	}
	return nil
}

const serverConfigHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

func addServerConfigHeaderIfNew(path string, data []byte) ([]byte, error) {
	if _, err := os.Lstat(path); err == nil {
		return data, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return append([]byte(serverConfigHeader), data...), nil
}

// SaveSSLConfig persists SSL settings through the files that currently own them.
func (cfg *Config) SaveSSLConfig() error {
	return cfg.saveAreaFile(cfg.MarshalSSLCommented)
}

// SaveAccountsArea writes account settings through their current source files.
func (cfg *Config) SaveAccountsArea() error {
	if err := cfg.SaveAuthSecrets(); err != nil {
		return fmt.Errorf("save external identity secrets: %w", err)
	}
	return cfg.saveAreaFile(cfg.MarshalAccountsCommented)
}

// SavePrivacyArea writes privacy settings through their current source files.
func (cfg *Config) SavePrivacyArea() error {
	return cfg.saveAreaFile(cfg.MarshalPrivacyCommented)
}

// SavePagesArea writes page settings through their current source files.
func (cfg *Config) SavePagesArea() error {
	return cfg.saveAreaFile(cfg.MarshalPagesCommented)
}

// determineConfigDir resolves the configuration directory
func determineConfigDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}

	if dir := os.Getenv("CONFIG_DIR"); dir != "" {
		return dir
	}

	// Check for portable mode
	if _, err := os.Stat("./config"); err == nil {
		return "./config"
	}

	// System or user install
	if getEUID() == 0 {
		return "/etc/casapps/cassocial"
	}

	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".config", "casapps", "cassocial")
}

// determineDataDir resolves the data directory
func determineDataDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}

	if dir := os.Getenv("DATA_DIR"); dir != "" {
		return dir
	}

	// Check for portable mode
	if _, err := os.Stat("./data"); err == nil {
		return "./data"
	}

	// System or user install
	if getEUID() == 0 {
		return "/var/lib/casapps/cassocial"
	}

	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".local", "share", "casapps", "cassocial")
}

// determineLogDir resolves the log directory
func determineLogDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}

	if dir := os.Getenv("LOG_DIR"); dir != "" {
		return dir
	}

	// Check for portable mode
	if _, err := os.Stat("./logs"); err == nil {
		return "./logs"
	}

	// System or user install
	if getEUID() == 0 {
		return "/var/log/casapps/cassocial"
	}

	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".local", "share", "casapps", "cassocial", "logs")
}

// DeterminePIDFile resolves the PID file path
func DeterminePIDFile(flagValue string) string {
	return determinePIDFile(flagValue, runtime.GOOS, appPaths.IsContainer())
}

func determinePIDFile(flagValue, goos string, inContainer bool) string {
	if inContainer || goos == "windows" {
		return ""
	}
	if flagValue != "" {
		return flagValue
	}

	if file := os.Getenv("PID_FILE"); file != "" {
		return file
	}

	// Check for portable mode
	if _, err := os.Stat("./data"); err == nil {
		return "./cassocial.pid"
	}

	// System or user install
	if getEUID() == 0 {
		name := appPaths.InternalName()
		return filepath.Join("/var/run", appPaths.InternalOrg(), name, name+".pid")
	}

	homeDir, _ := os.UserHomeDir()
	name := appPaths.InternalName()
	if goos == "darwin" {
		return filepath.Join(homeDir, "Library", "Application Support", appPaths.InternalOrg(), name, name+".pid")
	}
	return filepath.Join(homeDir, ".local", "share", appPaths.InternalOrg(), name, name+".pid")
}
