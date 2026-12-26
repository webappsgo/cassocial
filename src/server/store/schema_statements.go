package store

// schemaStatements contains the complete idempotent schema bootstrap. Each
// statement runs on every startup; no migration files or version table are used.
type schemaStatement struct {
	name string
	sql  string
}

var schemaStatements = []schemaStatement{
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS config (
    key VARCHAR(255) PRIMARY KEY,
    value TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_by VARCHAR(255) NOT NULL DEFAULT 'admin',
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS config_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS srv_secrets (
    key VARCHAR(255) PRIMARY KEY,
    value_enc TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by VARCHAR(255) NOT NULL
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS srv_secret_audit (
    key VARCHAR(255) NOT NULL,
    version BIGINT NOT NULL,
    node_id VARCHAR(63) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    delivered_at TIMESTAMP,
    PRIMARY KEY (key, version)
)
`},
	{name: "core schema", sql: `
-- Cassocial v1.0.0 - Initial Database Schema
-- This schema supports SQLite, PostgreSQL, and MariaDB/MySQL

-- Users Table
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL CHECK (length(username) BETWEEN 2 AND 39),
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    status TEXT CHECK (status IN ('active', 'suspended', 'pending')) DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    email_verified BOOLEAN DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'local',
    external_id TEXT,
    "groups" TEXT NOT NULL DEFAULT '[]',
    last_sync INTEGER,
    password_reset_token TEXT,
    password_reset_expires TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Profiles Table
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    slug TEXT UNIQUE NOT NULL,
    display_name TEXT CHECK (length(display_name) <= 100),
    bio TEXT CHECK (length(bio) <= 500),
    avatar_url TEXT,
    header_image_url TEXT,
    theme_id TEXT DEFAULT '00000000-0000-0000-0000-000000000001',
    custom_css TEXT,
    show_usernames BOOLEAN DEFAULT 1,
    is_public BOOLEAN DEFAULT 1,
    custom_domain TEXT,
    domain_verified BOOLEAN DEFAULT 0,
    analytics_enabled BOOLEAN DEFAULT 1,
    meta_title TEXT CHECK (length(meta_title) <= 60),
    meta_description TEXT CHECK (length(meta_description) <= 160),
    og_image_url TEXT,
    view_count INTEGER DEFAULT 0,
    qr_code_enabled BOOLEAN DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Services Table (5000+ predefined services)
CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    name TEXT UNIQUE NOT NULL,
    category TEXT CHECK (category IN ('social', 'professional', 'development', 'content', 'payment', 'gaming', 'communication', 'portfolio', 'other')),
    icon_url TEXT,
    icon_svg TEXT,
    url_pattern TEXT,
    background_color TEXT,
    text_color TEXT,
    popularity INTEGER DEFAULT 0,
    is_active BOOLEAN DEFAULT 1,
    requires_username BOOLEAN DEFAULT 1,
    placeholder_text TEXT,
    validation_pattern TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Links Table
CREATE TABLE IF NOT EXISTS links (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    service_id TEXT REFERENCES services(id),
    title TEXT CHECK (length(title) <= 100),
    username TEXT,
    url TEXT NOT NULL,
    icon_url TEXT,
    background_color TEXT,
    text_color TEXT,
    position INTEGER NOT NULL,
    is_active BOOLEAN DEFAULT 1,
    click_count INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Settings Table (No config files - everything here)
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Themes Table
CREATE TABLE IF NOT EXISTS themes (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    name TEXT NOT NULL,
    background_color TEXT DEFAULT '#1a1a1a',
    text_color TEXT DEFAULT '#ffffff',
    link_background TEXT DEFAULT '#2a2a2a',
    link_hover TEXT DEFAULT '#3a3a3a',
    link_text TEXT DEFAULT '#ffffff',
    border_radius TEXT DEFAULT '12px',
    font_family TEXT DEFAULT 'Inter, system-ui, sans-serif',
    preview_image TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Analytics Tables
CREATE TABLE IF NOT EXISTS analytics (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
    link_id TEXT REFERENCES links(id),
    event_type TEXT CHECK (event_type IN ('view', 'click')),
    ip_hash TEXT,
    user_agent TEXT,
    referrer TEXT,
    country TEXT,
    device_type TEXT CHECK (device_type IN ('mobile', 'tablet', 'desktop')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS analytics_sessions (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    country TEXT,
    region TEXT,
    city TEXT,
    device_type TEXT CHECK (device_type IN ('mobile', 'tablet', 'desktop')),
    browser TEXT,
    os TEXT,
    referrer_domain TEXT,
    referrer_path TEXT,
    utm_source TEXT,
    utm_medium TEXT,
    utm_campaign TEXT,
    landing_page TEXT,
    duration_seconds INTEGER,
    link_clicks INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS analytics_hourly (
    profile_id TEXT NOT NULL,
    hour TIMESTAMP NOT NULL,
    views INTEGER DEFAULT 0,
    unique_visitors INTEGER DEFAULT 0,
    total_clicks INTEGER DEFAULT 0,
    avg_duration_seconds INTEGER,
    top_referrer TEXT,
    top_country TEXT,
    PRIMARY KEY (profile_id, hour)
)
`},
	{name: "scheduler task state", sql: `
CREATE TABLE IF NOT EXISTS scheduler_tasks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    task_type TEXT NOT NULL DEFAULT 'global',
    enabled INTEGER NOT NULL DEFAULT 1,
    schedule TEXT NOT NULL,
    last_run INTEGER,
    next_run INTEGER,
    last_status TEXT,
    last_error TEXT,
    run_count INTEGER NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    locked_by TEXT,
    locked_at INTEGER
)
`},
	{name: "scheduler run history", sql: `
CREATE TABLE IF NOT EXISTS scheduler_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    node_id TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    status TEXT NOT NULL,
    error TEXT,
    duration_ms INTEGER
)
`},
	{name: "rate limit counters", sql: `
CREATE TABLE IF NOT EXISTS rate_limits (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 1,
    prev_count INTEGER NOT NULL DEFAULT 0,
    window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
)
`},
	{name: "backup history", sql: `
CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL UNIQUE,
    filepath TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    type TEXT NOT NULL DEFAULT 'auto',
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    checksum TEXT,
    notes TEXT
)
`},
	{name: "compliance breach records", sql: `
CREATE TABLE IF NOT EXISTS compliance_breaches (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'detected',
    severity TEXT NOT NULL,
    type TEXT NOT NULL,
    summary TEXT NOT NULL,
    description TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    discovered_at INTEGER NOT NULL,
    detected_by TEXT NOT NULL,
    detection_method TEXT NOT NULL,
    affected_data TEXT NOT NULL DEFAULT '[]',
    affected_count INTEGER NOT NULL DEFAULT 0,
    containment TEXT NOT NULL DEFAULT '',
    root_cause TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    contained_at INTEGER,
    notified_at INTEGER,
    resolved_at INTEGER,
    compliance TEXT NOT NULL DEFAULT '[]',
    notify_deadline INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
)
`},
	{name: "compliance breach events", sql: `
CREATE TABLE IF NOT EXISTS compliance_breach_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    breach_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}'
)
`},
	{name: "compliance report snapshots", sql: `
CREATE TABLE IF NOT EXISTS compliance_reports (
    id TEXT PRIMARY KEY,
    standard TEXT,
    state TEXT NOT NULL DEFAULT 'queued',
    requested_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    ready_at INTEGER,
    expires_at INTEGER,
    snapshot TEXT,
    sha256 TEXT,
    error TEXT
)
`},
	{name: "compliance report queue lock", sql: `
CREATE TABLE IF NOT EXISTS compliance_report_lock (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision BIGINT NOT NULL DEFAULT 0
)
`},
	{name: "compliance report queue lock row", sql: `
INSERT OR IGNORE INTO compliance_report_lock (id, revision) VALUES (1, 0)
`},
	{name: "security PGP key metadata", sql: `
CREATE TABLE IF NOT EXISTS security_pgp_key_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    fingerprint VARCHAR(40) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP,
    last_rotated_at TIMESTAMP,
    keyservers_published TEXT NOT NULL DEFAULT '[]',
    revoked BOOLEAN NOT NULL DEFAULT FALSE
)
`},
	{name: "scheduler node locks", sql: `
CREATE TABLE IF NOT EXISTS scheduler_task_locks (
    lock_key TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    locked_at INTEGER NOT NULL
)
`},
	{name: "scheduler node lock task index", sql: `CREATE INDEX IF NOT EXISTS idx_scheduler_task_locks_task ON scheduler_task_locks(task_id)`},
	{name: "scheduler history task index", sql: `CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`},
	{name: "scheduler history start index", sql: `CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`},
	{name: "rate limit window index", sql: `CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`},
	{name: "backup created index", sql: `CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`},
	{name: "compliance breach status index", sql: `CREATE INDEX IF NOT EXISTS idx_compliance_breaches_status ON compliance_breaches(status, discovered_at)`},
	{name: "compliance breach event index", sql: `CREATE INDEX IF NOT EXISTS idx_compliance_breach_events_breach ON compliance_breach_events(breach_id, at)`},
	{name: "IP block state", sql: `
CREATE TABLE IF NOT EXISTS ip_blocks (
    cidr TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    block_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    blocked_at BIGINT NOT NULL,
    expires_at BIGINT,
    offense_count INTEGER NOT NULL DEFAULT 0,
    auto_blocked INTEGER NOT NULL DEFAULT 0,
    blocked_by TEXT NOT NULL DEFAULT ''
)
`},
	{name: "IP block history", sql: `
CREATE TABLE IF NOT EXISTS ip_block_history (
    id TEXT PRIMARY KEY,
    cidr TEXT NOT NULL,
    ip TEXT NOT NULL,
    block_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    blocked_at BIGINT NOT NULL,
    expires_at BIGINT,
    offense_count INTEGER NOT NULL DEFAULT 0,
    auto_blocked INTEGER NOT NULL DEFAULT 0,
    blocked_by TEXT NOT NULL DEFAULT '',
    released_at BIGINT,
    released_by TEXT NOT NULL DEFAULT '',
    release_reason TEXT NOT NULL DEFAULT ''
)
`},
	{name: "IP block history lookup", sql: `CREATE INDEX IF NOT EXISTS idx_ip_block_history_cidr_time ON ip_block_history(cidr, blocked_at)`},
	{name: "core schema", sql: `
-- Footer Items
CREATE TABLE IF NOT EXISTS footer_items (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
    item_type TEXT CHECK (item_type IN ('text', 'link', 'social_row', 'badge', 'html')),
    content TEXT NOT NULL,
    position INTEGER NOT NULL,
    is_active BOOLEAN DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(profile_id, position)
)
`},
	{name: "core schema", sql: `
-- Profile Customization
CREATE TABLE IF NOT EXISTS profile_themes (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    background_type TEXT CHECK (background_type IN ('color', 'gradient', 'image')) DEFAULT 'color',
    background_value TEXT DEFAULT '#282a36',
    button_style TEXT CHECK (button_style IN ('rounded', 'square', 'pill')) DEFAULT 'rounded',
    button_animation TEXT CHECK (button_animation IN ('none', 'hover-lift', 'hover-glow')) DEFAULT 'hover-lift',
    button_shadow TEXT CHECK (button_shadow IN ('none', 'small', 'medium', 'large')) DEFAULT 'small',
    font_override TEXT,
    custom_css TEXT,
    link_thumbnail_position TEXT CHECK (link_thumbnail_position IN ('left', 'right', 'none')) DEFAULT 'left',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- QR Code Settings
CREATE TABLE IF NOT EXISTS qr_code_settings (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    size INTEGER DEFAULT 256 CHECK (size IN (128, 256, 512, 1024)),
    error_correction TEXT DEFAULT 'M' CHECK (error_correction IN ('L', 'M', 'Q', 'H')),
    style TEXT DEFAULT 'square' CHECK (style IN ('square', 'rounded', 'dots')),
    dark_color TEXT DEFAULT '#000000',
    light_color TEXT DEFAULT '#ffffff',
    logo_enabled BOOLEAN DEFAULT 0,
    logo_size INTEGER DEFAULT 30,
    format TEXT DEFAULT 'png' CHECK (format IN ('png', 'svg', 'pdf')),
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Import/Export Jobs
CREATE TABLE IF NOT EXISTS import_jobs (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} REFERENCES users(id),
    source TEXT CHECK (source IN ('linktree', 'linkstack', 'carrd', 'aboutme', 'csv', 'json')),
    status TEXT CHECK (status IN ('pending', 'processing', 'completed', 'failed')),
    file_path TEXT,
    result TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- API Management
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    last_used_at TIMESTAMP,
    expires_at TIMESTAMP,
    scopes TEXT,
    rate_limit INTEGER DEFAULT 1000,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS api_webhooks (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events TEXT NOT NULL,
    active BOOLEAN DEFAULT 1,
    failure_count INTEGER DEFAULT 0,
    last_triggered_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Social Features
CREATE TABLE IF NOT EXISTS profile_tags (
    profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY (profile_id, tag)
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS featured_profiles (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    featured_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    featured_until TIMESTAMP,
    reason TEXT
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS profile_verification (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    verified BOOLEAN DEFAULT 0,
    verification_type TEXT CHECK (verification_type IN ('email', 'domain', 'social', 'manual')),
    verification_data TEXT,
    verified_at TIMESTAMP,
    verified_by {{USER_ID_TYPE}} REFERENCES users(id)
)
`},
	{name: "core schema", sql: `
-- Content Moderation
CREATE TABLE IF NOT EXISTS blocked_patterns (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    pattern TEXT NOT NULL,
    pattern_type TEXT CHECK (pattern_type IN ('domain', 'url', 'word')),
    reason TEXT,
    severity TEXT CHECK (severity IN ('warning', 'block')),
    created_by {{USER_ID_TYPE}} REFERENCES users(id),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS reported_content (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    content_type TEXT CHECK (content_type IN ('profile', 'link')),
    content_id TEXT NOT NULL,
    reporter_ip_hash TEXT,
    reporter_email TEXT,
    reason TEXT CHECK (reason IN ('spam', 'inappropriate', 'phishing', 'copyright', 'other')),
    details TEXT,
    status TEXT CHECK (status IN ('pending', 'reviewing', 'resolved', 'dismissed')),
    moderator_id {{USER_ID_TYPE}} REFERENCES users(id),
    moderator_notes TEXT,
    action_taken TEXT CHECK (action_taken IN ('none', 'warning', 'edited', 'suspended', 'deleted')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Shortlinks
CREATE TABLE IF NOT EXISTS shortlinks (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    short_code TEXT UNIQUE NOT NULL,
    target_url TEXT NOT NULL,
    profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
    title TEXT,
    click_count INTEGER DEFAULT 0,
    expires_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Compliance & Privacy
CREATE TABLE IF NOT EXISTS user_consent (
    user_id {{USER_ID_TYPE}} PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    terms_version TEXT NOT NULL,
    terms_accepted_at TIMESTAMP NOT NULL,
    privacy_version TEXT NOT NULL,
    privacy_accepted_at TIMESTAMP NOT NULL,
    cookies_accepted BOOLEAN DEFAULT 0,
    cookies_accepted_at TIMESTAMP,
    marketing_consent BOOLEAN DEFAULT 0,
    marketing_consent_at TIMESTAMP,
    data_export_requested_at TIMESTAMP,
    deletion_requested_at TIMESTAMP,
    deletion_scheduled_for TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS data_exports (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} REFERENCES users(id) ON DELETE CASCADE,
    status TEXT CHECK (status IN ('pending', 'processing', 'completed', 'expired')),
    file_path TEXT,
    expires_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} REFERENCES users(id),
    subject_ref TEXT,
    action TEXT NOT NULL,
    resource_type TEXT,
    resource_id TEXT,
    ip_address TEXT,
    user_agent TEXT,
    metadata TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "audit subject references", sql: `ALTER TABLE audit_log ADD COLUMN subject_ref TEXT`},
	{name: "application secrets", sql: `
CREATE TABLE IF NOT EXISTS app_secrets (
    name VARCHAR(255) PRIMARY KEY,
    value TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    updated_at VARCHAR(64) NOT NULL
)
`},
	{name: "application secret versions", sql: `
ALTER TABLE app_secrets ADD COLUMN version BIGINT NOT NULL DEFAULT 1
`},
	{name: "application secret revocations", sql: `
CREATE TABLE IF NOT EXISTS app_secret_revocations (
    name VARCHAR(255) NOT NULL,
    version BIGINT NOT NULL,
    node_id VARCHAR(63) NOT NULL,
    revoked_at VARCHAR(64) NOT NULL,
    PRIMARY KEY (name, version, node_id)
)
`},
	{name: "learned public origins", sql: `
CREATE TABLE IF NOT EXISTS learned_origins (
    host TEXT PRIMARY KEY,
    scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https')),
    first_seen INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    observed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    source TEXT NOT NULL DEFAULT 'trusted_proxy'
)
`},
	{name: "learned public origin scheme", sql: `
ALTER TABLE learned_origins ADD COLUMN scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https'))
`},
	{name: "learned public origin index", sql: `
CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)
`},
	{name: "learned public origin samples", sql: `
CREATE TABLE IF NOT EXISTS learned_origin_samples (
    host TEXT NOT NULL,
    observed_at INTEGER NOT NULL
)
`},
	{name: "learned public origin samples index", sql: `
CREATE INDEX IF NOT EXISTS idx_learned_origin_samples_observed ON learned_origin_samples(observed_at)
`},
	{name: "core schema", sql: `
-- Profile Maintenance
CREATE TABLE IF NOT EXISTS profile_maintenance (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    status TEXT CHECK (status IN ('active', 'maintenance', 'suspended')),
    message TEXT,
    bypass_token TEXT,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    estimated_end TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id {{USER_ID_TYPE}} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token TEXT PRIMARY KEY,
    user_id {{USER_ID_TYPE}} NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
)
`},
	{name: "core schema", sql: `
-- Server Admins (separate from users per spec — different DB table)
CREATE TABLE IF NOT EXISTS server_admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    notification_email VARCHAR(320),
    notification_email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    is_primary BOOLEAN DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    password_changed_at TIMESTAMP
)
`},
	{name: "one-use delivery views", sql: `
CREATE TABLE IF NOT EXISTS delivery_views (
    id_hash TEXT PRIMARY KEY,
    owner_type TEXT NOT NULL CHECK (owner_type IN ('admin', 'user')),
    owner_id {{ACCOUNT_OWNER_ID_TYPE}} NOT NULL,
    value_enc TEXT NOT NULL,
    page_path TEXT NOT NULL,
    expires_at INTEGER NOT NULL
)
`},
	{name: "account lockout", sql: `CREATE TABLE IF NOT EXISTS account_login_failures (
	account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('admin', 'user')),
	account_id {{ACCOUNT_OWNER_ID_TYPE}} NOT NULL,
	attempted_at INTEGER NOT NULL
)`},
	{name: "account lockout index", sql: `CREATE INDEX IF NOT EXISTS idx_account_login_failures_window ON account_login_failures(account_kind, account_id, attempted_at)`},
	{name: "password lifecycle", sql: `CREATE TABLE IF NOT EXISTS password_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('admin', 'user')),
 account_id {{ACCOUNT_OWNER_ID_TYPE}} NOT NULL,
	hash TEXT NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)`},
	{name: "password lifecycle", sql: `CREATE INDEX IF NOT EXISTS idx_password_history_owner ON password_history(account_kind, account_id, created_at)`},
	{name: "admin email settings", sql: `ALTER TABLE server_admins ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE`},
	{name: "admin email settings", sql: `ALTER TABLE server_admins ADD COLUMN notification_email VARCHAR(320)`},
	{name: "admin email settings", sql: `ALTER TABLE server_admins ADD COLUMN notification_email_verified BOOLEAN NOT NULL DEFAULT FALSE`},
	{name: "account lockout", sql: `ALTER TABLE server_admins ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0`},
	{name: "account lockout", sql: `ALTER TABLE server_admins ADD COLUMN locked_until INTEGER`},
	{name: "password lifecycle", sql: `ALTER TABLE server_admins ADD COLUMN password_changed_at TIMESTAMP`},
	{name: "external identity fields", sql: `ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`},
	{name: "external identity fields", sql: `ALTER TABLE users ADD COLUMN external_id TEXT`},
	{name: "external identity fields", sql: `ALTER TABLE users ADD COLUMN "groups" TEXT NOT NULL DEFAULT '[]'`},
	{name: "external identity fields", sql: `ALTER TABLE users ADD COLUMN last_sync INTEGER`},
	{name: "user account fields", sql: `ALTER TABLE users ADD COLUMN last_login TIMESTAMP`},
	{name: "account lockout", sql: `ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0`},
	{name: "account lockout", sql: `ALTER TABLE users ADD COLUMN locked_until INTEGER`},
	{name: "user account fields", sql: `ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT 0`},
	{name: "user password reset fields", sql: `ALTER TABLE users ADD COLUMN password_reset_token TEXT`},
	{name: "user password reset fields", sql: `ALTER TABLE users ADD COLUMN password_reset_expires TIMESTAMP`},
	{name: "external identity indexes", sql: `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_external_identity ON users(source, external_id)`},
	{name: "external identity fields", sql: `ALTER TABLE server_admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'`},
	{name: "external identity fields", sql: `ALTER TABLE server_admins ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`},
	{name: "external identity fields", sql: `ALTER TABLE server_admins ADD COLUMN external_id TEXT`},
	{name: "external identity fields", sql: `ALTER TABLE server_admins ADD COLUMN "groups" TEXT NOT NULL DEFAULT '[]'`},
	{name: "external identity fields", sql: `ALTER TABLE server_admins ADD COLUMN last_sync INTEGER`},
	{name: "external identity indexes", sql: `CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_external_identity ON server_admins(source, external_id)`},
	{name: "OIDC session index", sql: `-- Cassocial v1.0.0: persist provider session bindings for RP and back-channel logout.
CREATE TABLE IF NOT EXISTS external_oidc_sessions (
		source TEXT NOT NULL,
		external_id TEXT NOT NULL,
		sid TEXT NOT NULL DEFAULT '',
		session_id TEXT PRIMARY KEY,
		account_type TEXT NOT NULL CHECK (account_type IN ('user', 'admin')),
		id_token TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`},
	{name: "OIDC logout replay protection", sql: `-- Cassocial v1.0.0: retain consumed OIDC logout token IDs until their expiry.
CREATE TABLE IF NOT EXISTS oidc_logout_jtis (
		source TEXT NOT NULL,
		jti TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		PRIMARY KEY (source, jti)
	)`},
	{name: "OIDC session lookup index", sql: `CREATE INDEX IF NOT EXISTS idx_external_oidc_sessions_provider_subject ON external_oidc_sessions(source, external_id, sid)`},
	{name: "OIDC logout expiry index", sql: `CREATE INDEX IF NOT EXISTS idx_oidc_logout_jtis_expires ON oidc_logout_jtis(expires_at)`},
	{name: "delivery view expiry index", sql: `CREATE INDEX IF NOT EXISTS idx_delivery_views_expires ON delivery_views(expires_at)`},
	{name: "server admin recovery codes", sql: `
CREATE TABLE IF NOT EXISTS server_admin_backup_codes (
    id TEXT PRIMARY KEY,
    admin_id {{ADMIN_ID_TYPE}} NOT NULL REFERENCES server_admins(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "server admin preferences", sql: `
CREATE TABLE IF NOT EXISTS admin_preferences (
    id TEXT PRIMARY KEY,
    admin_id {{ADMIN_ID_TYPE}} NOT NULL UNIQUE REFERENCES server_admins(id) ON DELETE CASCADE,
    theme TEXT NOT NULL DEFAULT 'dark',
    font_size TEXT NOT NULL DEFAULT 'medium',
    reduce_motion BOOLEAN NOT NULL DEFAULT 0,
    date_format TEXT NOT NULL DEFAULT 'auto',
    time_format TEXT NOT NULL DEFAULT 'auto',
    notifications TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Profile Views (raw event log for analytics)
CREATE TABLE IF NOT EXISTS profile_views (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    viewer_ip TEXT,
    referrer TEXT,
    user_agent TEXT,
    country TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "core schema", sql: `
-- Link Clicks (raw event log for link analytics)
CREATE TABLE IF NOT EXISTS link_clicks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    link_id TEXT NOT NULL,
    clicker_ip TEXT,
    referrer TEXT,
    user_agent TEXT,
    country TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS nodes (
    id VARCHAR(63) PRIMARY KEY,
    hostname VARCHAR(253) NOT NULL,
    ip_address VARCHAR(128) NOT NULL DEFAULT '',
    public_url TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    commit_hash TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    last_heartbeat TIMESTAMP NOT NULL,
    joined_at TIMESTAMP NOT NULL,
    display_name TEXT NOT NULL,
    uptime_seconds INTEGER NOT NULL DEFAULT 0,
    system_info TEXT NOT NULL,
    installation_secret_version INTEGER NOT NULL DEFAULT 0,
    server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
    cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,
    csrf_token_secret_version INTEGER NOT NULL DEFAULT 0,
    learned_origins_version TIMESTAMP
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS cluster_join_tokens (
    id VARCHAR(36) PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    hostname VARCHAR(253) NOT NULL,
    label VARCHAR(320) NOT NULL DEFAULT '',
    created_by VARCHAR(255) NOT NULL,
    created_on VARCHAR(63) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    used_by VARCHAR(63),
    lockout_until TIMESTAMP
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS srv_cluster_state (
    key VARCHAR(255) NOT NULL,
    node_id VARCHAR(255) NOT NULL DEFAULT '',
    value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (key, node_id)
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS outbox (
    seq BIGINT NOT NULL,
    idx INTEGER NOT NULL,
    event TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    PRIMARY KEY (seq, idx)
)
`},
	{name: "cluster remote schema", sql: `
CREATE TABLE IF NOT EXISTS replica_acks (
    node_id VARCHAR(63) NOT NULL,
    replica VARCHAR(255) NOT NULL,
    acked_seq BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL,
    PRIMARY KEY (node_id, replica)
)
`},
	{name: "cluster remote schema", sql: `
CREATE INDEX IF NOT EXISTS idx_srv_nodes_heartbeat ON nodes(last_heartbeat)
`},
	{name: "cluster remote schema", sql: `
CREATE INDEX IF NOT EXISTS idx_srv_cluster_join_tokens_expiry ON cluster_join_tokens(expires_at)
`},
	{name: "core schema", sql: `
-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_profiles_user_id ON profiles(user_id)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_profiles_slug ON profiles(slug)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_links_profile_id ON links(profile_id)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_links_position ON links(profile_id, position)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_analytics_profile_id ON analytics(profile_id)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_analytics_created_at ON analytics(created_at)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_analytics_sessions_profile ON analytics_sessions(profile_id)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_services_category ON services(category)
`},
	{name: "core schema", sql: `
CREATE INDEX IF NOT EXISTS idx_services_popularity ON services(popularity DESC)
`},
	{name: "default data", sql: `
-- Default Settings
INSERT OR IGNORE INTO settings (key, value) VALUES
('site_name', 'Cassocial'),
('initialized', 'false'),
('setup_completed', 'false'),
('maintenance_mode', 'false'),
('maintenance_message', 'We are upgrading our systems. Be back soon!'),
('maintenance_bypass_ips', '["127.0.0.1", "::1"]'),
('max_links_per_profile', '100'),
('max_profiles_per_user', '5'),
('upload_max_size_mb', '5'),
('allowed_image_types', '["jpg", "jpeg", "png", "gif", "webp"]'),
('cache_ttl_seconds', '3600'),
('rate_limit_requests', '100'),
('rate_limit_window_seconds', '60'),
('analytics_retention_days', '90'),
('analytics_anonymous_mode', 'false'),
('analytics_sampling_rate', '100'),
('session_timeout_minutes', '1440'),
('password_min_length', '8'),
('password_require_uppercase', 'false'),
('password_require_number', 'true'),
('password_require_special', 'false'),
('qr_code_size', '256'),
('default_theme_id', '00000000-0000-0000-0000-000000000001'),
('enable_custom_css', 'true'),
('ssl_auto_renew', 'true'),
('ssl_renew_days_before', '30'),
('smtp_provider', 'CUSTOM'),
('smtp_host', ''),
('smtp_port', '587'),
('smtp_security', 'STARTTLS'),
('smtp_user', ''),
('smtp_password', ''),
('smtp_from_name', 'Cassocial'),
('smtp_from_address', ''),
('admin_email', ''),
('smtp_enabled', 'false'),
('smtp_retry_count', '3'),
('smtp_retry_delay', '60'),
('notify_emergency', 'true'),
('notify_certificate', 'true'),
('notify_bug_report', 'true'),
('notify_user_registration', 'true'),
('notify_domain_verification', 'true'),
('notify_backup_status', 'true'),
('notify_high_traffic', 'true'),
('notification_batch_delay', '300'),
('default_footer', '[{"type": "text", "content": "© 2025 {username}"}, {"type": "links", "content": [{"text": "Privacy", "url": "/privacy"}, {"text": "Terms", "url": "/terms"}]}]'),
('gradient_presets', '[{"name": "Sunset", "value": "linear-gradient(135deg, #667eea 0%, #764ba2 100%)"}, {"name": "Ocean", "value": "linear-gradient(135deg, #667eea 0%, #764ba2 100%)"}, {"name": "Forest", "value": "linear-gradient(135deg, #11998e 0%, #38ef7d 100%)"}, {"name": "Fire", "value": "linear-gradient(135deg, #fc466b 0%, #3f5efb 100%)"}]')
`},
	{name: "remove obsolete custom domain toggle", sql: `
DELETE FROM settings WHERE key = 'enable_custom_domains'
`},
	{name: "default data", sql: `
-- Default Themes
INSERT OR IGNORE INTO themes (id, name, background_color, text_color, link_background, link_hover, link_text, border_radius, font_family) VALUES
('00000000-0000-0000-0000-000000000001', 'Dark (Dracula)', '#282a36', '#f8f8f2', '#44475a', '#6272a4', '#f8f8f2', '12px', 'Inter, system-ui, sans-serif'),
('00000000-0000-0000-0000-000000000002', 'Light', '#ffffff', '#212529', '#ffffff', '#f8f9fa', '#212529', '12px', 'Inter, system-ui, sans-serif')
`},
	{name: "password policy schema", sql: `
-- daily-9: require password change on next sign-in.
-- Allows admins to require a user to change their password on next login.
ALTER TABLE users ADD COLUMN force_password_change BOOLEAN NOT NULL DEFAULT 0
`},
	{name: "email verification schema", sql: `
-- daily-10: store email verification token hashes.
-- New installations create this table with the complete token-hash schema.
-- Older installations may have a token column without token_hash;
-- the additive schema update adds token_hash and its index.
-- On fresh databases the duplicate-column error is safely ignored.

ALTER TABLE email_verification_tokens ADD COLUMN token_hash TEXT
`},
	{name: "email verification schema", sql: `
CREATE UNIQUE INDEX IF NOT EXISTS idx_evtoken_hash
    ON email_verification_tokens (token_hash)
`},
	{name: "health statistics schema", sql: `
CREATE TABLE IF NOT EXISTS health_statistics (
    id INTEGER PRIMARY KEY,
    requests_total BIGINT NOT NULL DEFAULT 0
)
`},
	{name: "update check state", sql: `
CREATE TABLE IF NOT EXISTS update_check_state (
    id              TEXT PRIMARY KEY,
    channel         TEXT NOT NULL,
    current_version TEXT NOT NULL,
    latest_version  TEXT NOT NULL,
    available       BOOLEAN NOT NULL,
    checked_at      BIGINT NOT NULL
)
`},
	{name: "health statistics schema", sql: `
CREATE TABLE IF NOT EXISTS health_request_hours (
    hour_utc VARCHAR(20) PRIMARY KEY,
    requests BIGINT NOT NULL DEFAULT 0
)
`},
	{name: "notification history schema", sql: `
CREATE TABLE IF NOT EXISTS admin_notifications (
    id TEXT PRIMARY KEY,
    admin_id {{ADMIN_ID_TYPE}} NOT NULL REFERENCES server_admins(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    link TEXT NOT NULL DEFAULT '',
    is_read BOOLEAN NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "notification history schema", sql: `
CREATE TABLE IF NOT EXISTS user_notifications (
    id TEXT PRIMARY KEY,
    user_id {{USER_ID_TYPE}} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    link TEXT NOT NULL DEFAULT '',
    is_read BOOLEAN NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
`},
	{name: "notification history schema", sql: `
CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC)
`},
	{name: "notification history schema", sql: `
CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id, created_at DESC)
`},
}
