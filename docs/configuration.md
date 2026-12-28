# Configuration

Cassocial reads `{config_dir}/server.yml` and optional YAML overrides in
`{config_dir}/server.d/`. Non-secret settings may be stored in either file;
credentials belong in `secrets.yml`. The first run creates `server.yml` and
`secrets.yml`; the server creates no other file in
`server.d/` except `cluster.yml` in Cluster Mode. A setting change stays in
the file that currently supplies it. Command-line flags override every-start
environment variables, which override files and built-in defaults. The default
API version is `v1`; the default administration path is `administration`.

Set `server.public_origin` when an activation link must use a fixed public
origin instead of the first valid `DOMAIN` host. It is an absolute origin with
an optional port and no path, query, fragment, or credentials. Clearnet origins
must use HTTPS; HTTP is allowed only for loopback, private, or overlay hosts.
Set it in the URL Detection admin page or `server.yml`; there is no environment
variable for this setting.

`DOMAIN` entries are normalized on load: HTTP or HTTPS, ports, paths, queries,
fragments, trailing dots, and case are removed, Unicode names are converted to
ASCII IDNA, and duplicate normalized hosts collapse. Unsupported schemes and
entries with user information are ignored. A scheme-less activation link uses
the configured origin when present, then the server's HTTPS listener, then the
last scheme reported by a trusted proxy, and otherwise HTTP. Trusted proxy
scheme learning persists across restarts.

## Paths

On Linux and BSD, system installs use `/etc/casapps/cassocial` for
configuration, `/var/lib/casapps/cassocial` for data, and
`/var/log/casapps/cassocial` for logs. User installs use
`~/.config/casapps/cassocial` for configuration and
`~/.local/share/casapps/cassocial` for data and logs. macOS and Windows use
their platform application-support and program-data directories. Docker uses
`/config` and `/data` mounts. See [Installation](installation.md) for the
platform path table.

Set `CONFIG_DIR`, `DATA_DIR`, or `LOG_DIR` to override the corresponding
directory. The server accepts `--config`, `--data`, and `--log` as command-line
overrides.

Each directory is resolved on every startup using flag, environment variable,
the matching `*.dir` setting, then the platform default. The primary backup
directory uses `--backup`, `BACKUP_DIR`, and `backup.dir` in that order. When
the primary cannot be written, Cassocial writes verified backups to
`{data_dir}/backup/`; it retries sync-back before each backup run and retains
unsynced files until the primary copy is verified. Backup listings, tests, and
restores search both locations. `backup.state` in the data directory records
the stable default primary path and which directories have held backups; a
remote primary that has held a backup must contain its `.cassocial-backup`
marker when it becomes available again.

## Files

| File | Purpose |
|------|---------|
| `{config_dir}/server.yml` | Base configuration; any non-secret setting may live here. First run creates it with generated values and a fixed header comment. |
| `{config_dir}/server.d/*.yml`, `*.yaml` | Optional operator-managed overrides, applied in byte-wise filename order. |
| `{config_dir}/secrets.yml` | The single credential store; credentials are encrypted where supported and the file is mode `0600`. |

Drop-in filenames may describe an operator's own grouping, such as
`10-network.yml` or `20-mail.yaml`. Hidden files, backups (`*.bak`, `*~`,
`*.orig`), other extensions, and subdirectories are ignored. Symlinked
drop-in files are read through their links, but the server does not write
through them. The active `server.d/` directory is mode `0700` and each
drop-in is mode `0600`.

## Drop-in configuration

Put base values in `server.yml` and optional operator overrides in any
`{config_dir}/server.d/*.yml` or `*.yaml` file. Drop-ins are read in byte-wise
filename order after `server.yml`; later files override earlier values. Nested
maps merge by key, while a scalar or list replaces the earlier value. The
server never creates area drop-ins or moves a setting between files.

## Precedence

Values are applied from lowest to highest priority: built-in defaults,
`server.yml`, `server.d/` files in byte-wise filename order,
`server.d/cluster.yml` in Cluster Mode, `secrets.yml`, every-start environment
variables, then command-line flags. Maps merge recursively by key; a scalar or
list replaces the lower value. A missing or `null` value does not override a
lower layer. Empty values behave like missing unless the setting explicitly
defines empty as meaningful. Invalid values are ignored with a warning that
names the file and key.

For example, `server.yml` may set `server.port: 64400`, a later drop-in may set
`server.port: 64401`, and `PORT=64402` wins at runtime. A command-line port flag
wins over all three. Removing the environment variable exposes the drop-in
value again.

## Missing, empty, and invalid values

A missing or `null` value does not override a lower layer. Empty values
(`""`, `[]`, `{}`) also fall through unless a setting defines an empty value
as meaningful: an empty `web.cors` disables CORS, an empty
`web.security.keyservers` publishes the key nowhere, an empty registration
allow-list permits every domain, empty tracking type disables analytics, and an
empty or whitespace-only effective `web.security.policy` value selects the
built-in disclosure policy. A custom policy is Markdown limited to 65,536
UTF-8 bytes and is saved to its current configuration owner, including
`server.yml` when that file owns the setting.
Invalid values are ignored and the next lower value applies. Configuration
files that cannot be parsed contribute nothing at startup; the error is logged
and the file is left in place. An unparseable `server.yml` contributes nothing
and falls back to defaults. An unparseable `secrets.yml` is never replaced:
the server starts with every secret unavailable, operator authentication fails
closed, and health reports `degraded` with `secrets_unreadable`. One error log
names the secrets file and parser line. Fix the file and restart to load it.
A malformed operator token is
preserved, fails operator authentication closed, and reports
`server_token_invalid`; it does not stop startup. An unusable
`server.yml`/`secrets.yml` permission state remains a startup error.

## Where changes are saved

The admin panel, CLI, setup flow, and API write each changed setting to the file
that currently supplies its effective value: the drop-in that defines it,
`server.yml` when the base file defines it or only a built-in default applies,
and `secrets.yml` for credentials. The write updates only that key, preserves
the surrounding order and comments, and replaces the file atomically with
mode `0600`. A read-only owner file makes the change fail with that filename;
the server never writes the setting to a different file. A value controlled by
an environment variable or command-line flag is read-only and identifies its
source.

## Environment variables

Every-start variables locate files, select the listener/host/mode, or control
terminal output. They always override file values and are never saved:

| Variables | Purpose |
|-----------|---------|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR` | Runtime paths; command-line flags take precedence where available. `BACKUP_DIR` overrides `backup.dir`. |
| `PORT`, `LISTEN`, `DOMAIN`, `HOSTNAME`, `MODE`, `DEBUG`, `PID_FILE`, `TZ` | Listener, hostname, mode, process, and timezone settings. `HOSTNAME` is a runtime-provided fallback. |
| `CASSOCIAL_OUTPUT_COLOR`, `CASSOCIAL_OUTPUT_EMOJI`, `NO_COLOR`, `TERM` | Terminal output preferences and terminal capability. |

### Public host and generated URLs

`DOMAIN` accepts one host or a comma-separated list. The first valid entry is
the primary public host; invalid entries are skipped with one startup warning.
Input host names must be DNS names with an ICANN-recognized public suffix in
production; IP literals, single-label hosts, and local names are rejected.
Development mode also accepts `localhost`, `dev.local`, `app.test`, and
`staging.internal`; the exact project name is accepted only as a `DOMAIN`
entry. IP literals and other single-label input names remain invalid. The
server-detected public-IP fallback is a valid generated URL host and does not
pass through input host validation; it is not used to request a certificate.
For request URLs, forwarded host headers are honored
only when the connecting peer is a trusted proxy. Otherwise the request `Host`
is used only when it is valid and allowed by `DOMAIN`; a host that fails this
check falls back to the first configured domain. With no `DOMAIN`, a valid
request host can be used.

When there is no request context, host resolution checks `DOMAIN`, the operating
system hostname, the runtime-provided `HOSTNAME`, the cached externally
discovered public IPv6, then cached public IPv4. Discovery runs on startup and
every 12 hours, trying `ifcfg.us`, `ifconfig.co`, `ifconfig.me`, `api.ipify.org`,
`icanhazip.com`, then `checkip.amazonaws.com` over each address family. A public
IPv6 address on a local interface is used only when no external IPv6 lookup
succeeds; local IPv4 addresses are not used as a public-address fallback.
Each external lookup uses its configured plain-HTTP endpoint and accepts only
an HTTP 200 response containing a bare public address; a failed or non-200
service is skipped in order for that address family.
Loopback, private, link-local, and app-managed `.onion`, `.i2p`, and `.exit`
hosts are not public `DOMAIN` values. If no host resolves, the server logs one
warning and leaves generated public URLs empty instead of guessing `localhost`.
`server.fqdn` records the detected host for operator reference; it does not
override these URL rules.

`server.url_detection` controls trusted-proxy learning. Defaults are learning
enabled, three request samples, a five-minute analysis window, change logging,
and live reload. Two or more explicit `DOMAIN` entries skip learning. With one
entry, only its strict subdomains are learned; with none, trusted-proxy hosts
are learned. A wildcard is inferred only for an eTLD+1 with its apex and at
least one strict subdomain; learned hosts also need the configured sample
count within the analysis window. These settings and current learned domains
are available on the URL Detection admin page. With `live_reload: true`, newly
learned hosts and samples are visible to URL and CORS resolution immediately;
with it disabled, those values are loaded from the database at startup and new
observations take effect after restart. Expired samples leave inference after
the configured analysis window in either mode.

Initialization variables are read only when `server.yml` does not exist. They
seed the first configuration and later changes have no effect:

| Variables | Initial settings |
|-----------|------------------|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `server.branding.title`, `server.branding.tagline` |
| `DATABASE_URL`, `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Database connection; credentials belong in `secrets.yml`. `DATABASE_DRIVER` is a deprecated `DB_TYPE` alias. |
| `CACHE_URL`, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Cache connection; credentials belong in `secrets.yml`. |
| `I2P_ENABLED` | Initial I2P setting. `--i2p` is the runtime override. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Initial SMTP transport, credential, and sender settings. |

`server.branding.tagline` and `server.branding.description` each accept either
one string for every language or a map such as `{en: "English", fr:
"Français"}`. Map keys must be in `server.i18n.available_languages`; unknown
keys are ignored with a warning. Requests use the selected language, then
`server.i18n.default_language`, then `en`, then the first map entry. The title
remains a single untranslated brand name. `APPLICATION_TAGLINE` seeds a scalar
tagline on first run.

`CLUSTER_API_KEY` and `CLUSTER_API_SERVER` are read while a node has not yet
joined a cluster and ignored after it joins. Command-line flags have the
highest priority; every-start environment variables override files; init-only
variables are ignored after first-run seeding. If `secrets.yml` is unparseable,
credential-bearing `DATABASE_URL` values and `SMTP_PASSWORD` are ignored rather
than written to either configuration file; a non-credential database URL may
still seed the first-run configuration.

## Cache

The default `cache.type` is `memory`, which works for a single instance.
Use `valkey` or `redis` for a shared cache; cluster and mixed database modes
require one. `none` disables cache operations. Configure the connection with
either `cache.url` or the individual `host`, `port`, `username`,
`password`, and `db` settings. A URL takes precedence over those fields, and a
credential-bearing URL or password is stored in `secrets.yml`.

Redis URLs use `redis://` or `rediss://`; Valkey URLs use `valkey://` or
`valkeys://`. The secure schemes enable TLS. A local Valkey socket can be set
as `cache.host: unix:///run/valkey/valkey.sock` or, on first run, through
`CACHE_URL=unix:///run/valkey/valkey.sock`. The Unix socket form does not use
TLS. For field-based TLS, set `tls: true`; `tls_skip_verify` defaults to true.
Set `tls_ca` to a file under `{config_dir}/ssl/` to verify the server with that
CA, and set `tls_cert` and `tls_key` together for client-certificate
authentication. `pool_size`, `min_idle`, `timeout`, `prefix`, and `ttl` control
connection pooling and cache key behavior. Redis Cluster uses `cluster: true`
and `cluster_nodes`.

## Cluster Mode

Cluster-shared settings are synchronized through the database and the generated
`server.d/cluster.yml`, which is always applied after every operator drop-in.
Node-local settings stay in each node's `server.yml` or operator drop-ins. A
local edit to a shared setting has no effect while the cluster value is active.
Backups include `server.yml`, `server.d/`, and `secrets.yml` when present.

The root `cluster` section contains the node-local `node_id`, `display_name`,
and `public_url` settings, plus the shared `prune_after` threshold. The node ID
defaults to the valid lowercased hostname label or a random `node-` ID; the
display name defaults to the hostname. `prune_after` defaults to `1h`; `0`
disables automatic pruning, a bare number means hours, and `m`, `h`, or `d`
suffixes select minutes, hours, or days. Nonzero thresholds below one minute
and unparseable values fall back to `1h`.

## Upgrading

If `server.yaml` exists and `server.yml` does not, startup renames it to
`server.yml`. The former `yaml.d/` directory is renamed to `server.d/` once
when the new directory is absent. If both drop-in directories exist,
`server.d/` wins and `yaml.d/` is ignored with one warning. If the configuration
mount is read-only, Cassocial reads `yaml.d/` as `server.d/` and warns once.

Legacy setting names are migrated in place in the file where they were found;
the server never moves settings between files. Before changing a legacy key,
startup saves a byte-for-byte `.bak` beside that file, then atomically rewrites
only the affected keys while preserving other content and comments. `.bak`
files are never loaded. On a read-only mount, the legacy spelling remains
readable for that run and Cassocial warns once.

Account settings may be placed in `server.yml` or in an operator-managed
drop-in. For example, an operator can enable Regular User accounts and choose
registration mode in `server.yml`:

```yaml
server:
  users:
    enabled: true
    username_blocklist_extra: []
    roles:
      available: [admin, moderator, user, readonly]
      default: user
      permissions:
        readonly: [read]
    registration:
      mode: open
      require_email_verification: true
  admin_path: administration
  admin:
    email: ""
```

The admin settings page can enable Regular User accounts and choose `open` or
`private` registration. It writes settings to their owning file. When another
configuration file overrides an account setting, the admin page shows that
setting as read-only and identifies the overriding file; edit the owning
configuration file instead.

For example, an operator can enable I2P in
`{config_dir}/server.d/50-i2p.yml`:

```yaml
server:
  i2p:
    enabled: true
```

CLI release distribution and minimum-version settings belong in `server.yml`
unless an operator places them in a drop-in. The server reads CLI release files from
`{data_dir}/cli` by default; operators provision `version.txt`, `sha256.txt`,
and the platform-named binaries from a release. Downloads are public by
default. Set `require_auth: true` to require a bearer token.

All `server.update.*` settings may be stored in `server.yml` or an operator
drop-in. In Cluster Mode, shared values are synchronized through the generated
`server.d/cluster.yml`. The release channel can also be changed with
`cassocial --update branch {stable|beta|devel}`.

```yaml
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
server:
  update:
    cli_min_version: ""
```

The onion address exposure policy can be stored in `server.yml` or an operator
drop-in:

```yaml
server:
  tor:
    expose: false
    contact_email: ""
```

The active drop-in directory must be mode `0700`; `server.yml`, `secrets.yml`,
and each drop-in must be mode `0600`. The server corrects these modes at
startup.
Hidden files, backup files, non-YAML files, and subdirectories are ignored.

## Main settings

The following shows an illustrative merged view of canonical SMTP,
network-security, and web settings; it is not a complete file template. Store
base values in `server.yml` and operator overrides in drop-ins. See the setting
reference below for supported keys.

```yaml
server:
  address: "0.0.0.0"
  port: 64500
  fqdn: "YOUR_SERVER_HOSTNAME"
  public_origin: "https://social.example.com"
  mode: production
  api_version: v1
  baseurl: /
  healthz:
    root:
      enabled: false
  trusted_proxies:
    additional: []
    client_ip_header: auto
  branding:
    title: Cassocial
    tagline: ""
    description: ""
    content:
      header:
        format: html
        body: '<span>Operator notice</span>'
      about:
        format: md
        body:
          default: |
            Run by the Example team.
          fr: |
            Géré par l’équipe Example.
      privacy:
        format: md
        body: |
          Additional deployment-specific privacy information.
      footer:
        format: html
        body: '<p>Powered by <strong>Example</strong></p>'
      terms:
        format: md
        body: |
          ## Additional terms
          The operator’s terms apply.
  i18n:
    default_language: en
    available_languages: [en, es, fr, de, it, ar, ja, zh]
  security:
    password:
      min_length: 8
      require_uppercase: false
      require_lowercase: false
      require_number: false
      require_special: false
      max_age_days: 0
      history_count: 0
    reports:
      retention_days: 365
    allowlist: []
    blocklists:
      enabled: true
      auto_update: true
      extra_sources: []
      action: reject
      reject_message: ""
      log_blocked: true
  geoip:
    enabled: true
    deny_countries: []
    allow_countries: []
    presets: {}
  i2p:
    enabled: false
    expose: false
    binary: ""
    sam_address: "127.0.0.1:7656"
    virtual_port: 80
    inbound_length: 3
    outbound_length: 3
    inbound_quantity: 5
    outbound_quantity: 5
    signature_type: 7
    bootstrap_timeout: 300
  notifications:
    email:
      smtp:
        host: ""
        port: 587
        username: ""
        tls: auto
      from:
        name: Cassocial
        email: "no-reply@YOUR_SERVER_HOSTNAME"
  database:
    driver: sqlite
    name: "{data_dir}/db/server.db"

web:
  cors: "*"
  robots:
    allow: ["/", "/api"]
    deny: []
  security:
    report_url: "https://github.com/webappsgo/cassocial/security/advisories/new"
    keyservers: ["keys.openpgp.org"]
    expires: "{1year}"
  headers:
    clear_site_data_on_logout: true
    clear_site_data_on_account_delete: true
    clear_site_data_on_consent_withdrawal: true
    clear_site_data_execution_contexts: false
  ui:
    theme: dark
    accent: ""
  announcements:
    enabled: true
    messages: []
  csrf:
    enabled: true
    token_length: 32
    cookie_name: csrf_token
    header_name: X-CSRF-Token
    secure: auto
    exempt_paths: []
```

Announcements may be stored in `server.yml` or an operator drop-in. Each message has a
stable `id`, a `type` (`warning`, `info`, `error`, or `success`), a `title`, a
`message`, ISO 8601 `start` and `end` timestamps, and a `dismissible` flag.
IDs must be unique and contain 1 to 64 lowercase letters, digits, or hyphens.
Invalid IDs in hand-edited configuration are skipped with one warning that names
the message position. No message-count or title/message length limit is imposed.
Visitors see active messages in configuration order; dismissals are stored in
the `dismissed_announcements` cookie until its expiry. Changing an ID shows
that announcement again.

`web.robots.allow` and `web.robots.deny` are lists of absolute paths used to
generate `/robots.txt`; defaults are `[/, /api]` and `[]`. Rules that target
`/server/{admin_path}` are rejected so public crawler output never discloses
the configured administrator route. The sitemap applies these same rules.

`web.cors` defaults to `*`, which allows every origin without credentials. A
comma-separated list allows only listed HTTP or HTTPS origins, and an empty
value disables CORS. The optional root `/healthz` alias is controlled by
`server.healthz.root.enabled` (default `false`).

The `web.headers.clear_site_data_*` settings control browser storage clearing
on logout, queued account deletion, and consent withdrawal. The separate
`clear_site_data_execution_contexts` setting controls whether token-revocation
responses also reload open browser contexts. The three event settings default
to `true`; execution-context reloads default to `false`.

`web.ui.accent` accepts a six-digit `#RRGGBB` color. Cassocial derives a
contrast-safe accent for dark and light themes in the generated runtime
stylesheet. An invalid value is ignored and the built-in color remains active.

The port shown is an example value; the generated configuration selects an
available port in the 64000–64999 range. Use the configured port when
connecting directly, or use the container and reverse-proxy settings in
[Installation](installation.md).

## Regular User registration

Regular User accounts are disabled by default. Enable multi-user mode to
activate account and profile features. In that mode, `open` is the default
registration mode; `private` disables public self-registration while allowing
Server Admin invitations and direct account creation.

These settings may be stored in `server.yml` or an operator drop-in. The admin settings page
can enable accounts and select either mode unless a different file owns the
effective setting; externally overridden values are read-only in the page.

```yaml
server:
  users:
    enabled: true
    username_blocklist_extra: []
    registration:
      mode: open
      require_email_verification: true
      allowed_domains: []
      blocked_domains: []
      invite_expiration: 7d
```

When open registration is active, `allowed_domains` restricts email domains;
an empty list permits all domains. `blocked_domains` excludes specific
domains. User invitation links default to seven days; configure
`invite_expiration` as `1h`, `6h`, `24h`, `48h`, or `7d` to change that period.
Direct admin-created account activation links expire after exactly 24 hours.
Password-reset links expire after one hour by default; set
`user.password_reset_ttl` to a positive Go duration such as `30m` or
`2h` to change that lifetime.
The shared login second-factor handoff expires after five minutes by default;
set `user.auth.partial_session_ttl` from `1m` through `15m` to change the
browser cookie and API partial-token lifetime.
`username_blocklist_extra` adds exact normalized username blocks after the
built-in regular-user blocklist; it does not replace the shared reserved-name
rules.

The immutable built-in roles are `admin`, `moderator`, and `user`. Custom role
names must be unique lowercase slugs and must define a permission list using
only `read`, `write`, `delete`, and `moderate`. The selected default must be in
`available`. Configuration seeds custom roles once; role edits made in the
admin UI or API persist in the database and are not overwritten on restart.
Built-in role permissions cannot be changed. The `admin` Regular User role does
not grant Server Admin access.

Email verification is required only when
`server.users.registration.require_email_verification` is `true` and SMTP is
working. If the setting is `false` or SMTP is unavailable, email addresses are
auto-verified. Configure SMTP in `notify.email`; see the
[SMTP guide](examples/smtp.md).

## Setting reference

The settings below are YAML paths. Omitted values use built-in defaults.
Settings may be stored in `server.yml` or an operator drop-in; server-initiated
changes are written to the current owner file. Unknown keys in defined sections
are ignored with a warning.

| YAML path | Purpose and behavior |
|-----------|----------------------|
| `server.address`, `server.port` | Listen address and port; the generated port is selected from 64000–64999. A port may be one value or an `HTTP,HTTPS` pair (for example, `8090,8443`); the pair requires SSL and redirects HTTP requests to HTTPS. `PORT` uses the same syntax. |
| `server.fqdn`, `server.mode`, `server.debug` | Detected hostname for operator reference, `production`, `development`, or explicit `debug` mode, and debug setting. `DOMAIN` selects the public host; `MODE` selects the run mode. |
| `server.api_version` | API version segment; stored in node-local `server.yml`. |
| `server.admin_path` | Server Admin URL path segment; stored in `server.yml` unless an operator drop-in supplies it. |
| `server.admin.email` | Private fallback recipient for Server Admin notices; stored in `server.yml` unless an operator drop-in supplies it. |
| `server.users.enabled` | Enable Regular User accounts and multi-user features; defaults to `false`. |
| `server.users.registration.mode` | Public self-registration mode: `open` (default when multi-user mode is enabled) or `private`. |
| `server.users.registration.require_email_verification` | Require email verification only when enabled and SMTP is working; otherwise addresses are auto-verified. |
| `server.users.registration.allowed_domains`, `.blocked_domains` | Domain allow-list and block-list for open registration; an empty allow-list permits every domain. |
| `server.users.registration.invite_expiration` | User invite lifetime: `1h`, `6h`, `24h`, `48h`, or `7d`; defaults to `7d`. |
| `server.security.mfa.enabled`, `.methods` | Require an MFA factor for Server Admin accounts (off by default) and allow `totp`, `passkey`, or both for enrollment. Methods default to `[totp, passkey]`; an empty or unsupported list is invalid. |
| `server.baseurl` | URL path prefix for the installation, such as `/myproject`; defaults to `/` and appears in startup URLs. Trusted reverse-proxy prefix headers take precedence per request. |
| `server.trusted_proxies.additional`, `server.trusted_proxies.client_ip_header` | Explicit trusted proxy addresses/CIDRs and the forwarding header policy (`auto` or a supported header name). |
| `server.healthz.root.enabled` | Mount `/healthz` as a direct alias of `/server/healthz`; disabled by default. |
| `server.branding.title`, `.tagline`, `.description`, `.content.about`, `.content.privacy`, `.content.terms`, `.content.footer` | Site branding and operator-authored information-page content. Footer uses `{ format: html, body: ... }`; a body may be one string or a language map with an optional `default`. The sanitized fragment appears above the built-in application footer. |
| `server.seo.keywords` | Keywords used by page metadata. |
| `server.contact.admin.email`, `.security.email`, `.abuse.email`, `.general.email`, `.dpo.name`, `.dpo.email` | Public operator contact roles. |
| `server.pages.contact.enabled`, `.captcha`, `.captcha_site_key`, `.success_message` | Public contact form availability and response behavior. Secret captcha credentials are not serialized in this file. |
| `server.pages.contact.antispam.honeypot`, `.min_fill_seconds`, `.max_age_seconds`, `.per_ip`, `.per_email`, `.global`, `.window`, `.max_links`, `.reject_markup`, `.blocked_words`, `.blocked_email_domains`, `.strikes`, `.ban_hours`, `.review_min_seconds`, `.review_max_seconds`, `.duplicate_window_hours` | Honeypot, submission timing, IP/email/global limits, window, link and markup limits, blocked words/domains, strike and ban thresholds, review timing, and duplicate-report window. |
| `server.pages.help.content` | Operator-authored Help page content. |
| `server.pages.help.mcp` | Project-specific MCP usage guidance shown on `/server/help/mcp`. The admin editor writes this key to the configuration file that currently supplies it. |
| `web.llms.include_endpoints`, `.include_schemas`, `.custom_sections` | Control whether generated API operations and their available schema summaries appear in the public llms.txt document (defaults: `true`, `false`, and `[]`). Custom sections are appended in order; each has a 1–80 character `title` and Markdown `content` up to 4096 characters, with a maximum of 10 entries. HTML is escaped and links are limited to HTTPS or relative paths. |
| `server.privacy.data.sold`, `.stored_on_server`, `.sharing` | Public privacy disclosures about storage and conditional sharing. Each sharing entry has `condition`, `when`, and `data`. |
| `server.privacy.retention.period`, `.export_available`, `.deletion_available` | Public retention, export, and deletion disclosures. |
| `server.privacy.consent.show_until_acknowledged`, `.message`, `.message_if_sold`, `.policy.text`, `.policy.url`, `.policy.version`, `.buttons.decline`, `.buttons.accept`, `.show_preferences`, `.preferences_text` | Consent banner behavior and wording, policy link and version, and granular preference link. |
| `server.privacy.cookies.preferences_enabled`, `.analytics_enabled` | Whether preference and analytics categories are offered. Essential cookies are fixed on; category descriptions and analytics suffixes come from localized strings. |
| `server.privacy.third_party.services` | Third-party service disclosures; each item has `name`, `purpose`, `data_sent`, and an HTTPS `policy_url`. |
| `server.branding.content.{header,about,privacy,footer,terms}` | Optional operator page content as `format` plus a string or language map under `body`; saved from the Server Admin Pages editor, except header/footer which have dedicated editors. Header/footer accept HTML only. About, Privacy, and Terms accept Markdown, HTML, or plain text; legacy scalar entries are read as Markdown. |
| `server.compliance.gdpr`, `.ccpa`, `.hipaa`, `.soc2`, `.pci_dss`, `.iso27001`, `.fedramp`, `.lgpd`, `.pipeda`, `.appi`, `.pdpa` | Compliance standards; all default to `false`. Enabling any standard requires encrypted backups. |
| `server.tracking.type`, `.id`, `.url` | Consent-gated analytics provider settings. Supported providers are `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, and `cloudflare`; empty or `none` disables tracking. Matomo, Piwik, OWA, and Umami require a URL; Fathom and Plausible allow an optional URL. |
| `security.reports.retention_days` | Retention period for security reports. |
| `server.security.encryption_key`, `.encryption_key_version` | Managed encryption key metadata. The application provisions and rotates this key; operators should not set or copy key material manually. |
| `server.security.allowlist` | Trusted IP/CIDR entries, each with `cidr` and a required `description`. |
| `server.security.blocklists.enabled`, `.auto_update`, `.action`, `.reject_message`, `.log_blocked` | Blocklist enforcement policy. `action` is `reject` or `drop`; the built-in FireHOL Level 1 source remains available. |
| `server.security.blocklists.extra_sources` | Additional HTTPS sources with `id`, `type` (`ip` or `domain`), `url`, and optional `enabled`. |
| `server.geoip.deny_countries`, `.allow_countries`, `.presets` | Always-active local GeoIP lookups and ISO 3166-1 alpha-2 country filtering. Dataset refresh is controlled separately by the `geoip_update` scheduler task. An allow-list takes precedence over a deny-list. |
| `server.i2p.enabled`, `.expose`, `.binary`, `.sam_address`, `.virtual_port`, `.inbound_length`, `.outbound_length`, `.inbound_quantity`, `.outbound_quantity`, `.signature_type`, `.bootstrap_timeout` | I2P provider, SAM bridge, tunnel, and bootstrap settings. The generated container default enables I2P; bare-metal defaults disable it. |
| `tor.enabled`, `.binary`, `.expose`, `.contact_email`, `.use_network`, `.allow_user_preference` | Start the hidden service when Tor is available, optionally select its executable, publish its onion address through autodiscovery, set the Tor-only contact address, and configure outbound network preferences. Defaults are `true`, auto-detected, `false`, empty, `false`, and `true`, respectively. |
| `server.update.cli_min_version`, `.agent_min_version` | Minimum client versions included in autodiscovery responses when configured. |
| `server.update.branch`, `.auto_install`, `.defer_days` | Server release channel (`stable`, `beta`, or `devel`; aliases normalize to `devel`), scheduled auto-install toggle (off by default; installation requires a root-started server and is otherwise skipped with an admin notification), and stable/beta release age gate (0–365 days; scheduled checks only). Manual checks bypass deferral. |
| `cli.binary_download.dir`, `.require_auth` | Operator-provisioned CLI release directory and whether downloads require a bearer token; default directory is `{data_dir}/cli`, downloads are public by default. |
| `server.backup.retention.max_backups`, `.keep_weekly`, `.keep_monthly`, `.keep_yearly`, `.max_total_size` | Full-backup retention and storage cap. The size cap accepts bytes or a percentage of the backup volume. |
| `server.backup.encryption.enabled` | Backup encryption state. The password is held in the protected secret store and is not a YAML value. |
| `server.restore.max_archive_size`, `.max_expanded_size`, `.max_files`, `.max_file_size`, `.max_ratio` | Limits checked before and during backup archive extraction. |
| `scheduler.backup_daily.enabled`, `.schedule` | Daily full backup and differential task state and schedule. Retention remains under `server.backup.retention`. |
| `scheduler.backup_hourly.enabled`, `.schedule` | Optional cumulative hourly differential task; disabled by default. |
| `scheduler.disk_check.enabled`, `.schedule` | Checks disk pressure every five minutes and syncs backups waiting in the fallback to an available primary. |
| `scheduler.database_check.enabled`, `.schedule` | Runs the write/read database health probe every minute by default and drives database failure notifications and remote mirror failover. |
| `scheduler.notification_queue.enabled`, `.schedule` | Send queued breach notices and record delivery failures without retrying failed emails; runs every minute by default. |
| `scheduler.public_ip_refresh.enabled`, `.schedule` | Refresh the validated public IP snapshot on startup and every 12 hours; external lookups are tried per address family, with local IPv6 as the only interface fallback. |
| `notify.webui.position` | Toast placement: `top-right`, `top-left`, `bottom-right`, or `bottom-left`. |
| `notify.webui.duration`, `.warning_duration` | Success/info and warning toast lifetime in seconds; `0` means manual dismissal. Error toasts always require manual dismissal. |
| `notify.database_error.enabled`, `.failures`, `.repeat` | Enable database failure notifications, the consecutive probe failure threshold (default `3`), and repeat interval (default `24h`). A remote outage switches to the mirror and notifies immediately. |
| `notify.disk_low.enabled`, `.threshold_percent`, `.repeat` | Enable per-volume disk warnings, used-space threshold (default `85`), and repeat interval (default `24h`). |
| `notify.email.smtp_host`, `notify.email.smtp_port`, `notify.email.smtp_username`, `notify.email.smtp_password`, `notify.email.smtp_tls`, `notify.email.from_name`, `notify.email.from_email` | Canonical SMTP relay and sender configuration. The SMTP password is stored in `{config_dir}/secrets.yml`; the admin UI never returns it. |
| `notify.email.events_{event}` | Server default email preference for each named notification event. User preferences can override these defaults for events with an email template; required security events remain enabled. |
| `server.admin.email` | Default Server Admin contact address. Account credentials are stored in the database, not here. |
| `server.i18n.default_language`, `.available_languages` | Default locale and enabled locales from the embedded language registry. The default enables all eight shipped locales; operators may narrow the list but must retain Arabic, German, English, Spanish, French, and Italian. Locale files are embedded in the binary and are not loaded from disk at runtime. |
| `server.user`, `server.group` | Operating-system user and group used by service operations. |
| `server.pidfile`, `server.daemonize` | Enable PID-file creation and configure daemon startup behavior. |
| `db.driver`, `.url`, `.host`, `.port`, `.name`, `.user`, `.password`, `.ssl_mode`, `.max_connections`, `.max_idle_connections` | Database driver and connection pool. A configured `url` takes precedence over individual connection fields. The libSQL auth token is stored only as `db.token` in `secrets.yml`. |
| `db.cache.path`, `.sync_interval`, `.max_age` | Local SQLite mirror path, sync cadence, and maximum mirrored read age for a remote primary. Defaults are `{data_dir}/db/cache.db`, `30s`, and `1h`; the mirror is mandatory for remote drivers. |
| `logging.level`, `logging.format` | Log threshold (`debug`, `info`, `warn`, `error`) and format (`text`, `json`). |
| `ssl.enabled`, `.cert_file`, `.key_file`, `.letsencrypt`, `.domain` | HTTPS certificate settings. Certificate files and private keys require restrictive permissions. |
| `email.enabled`, `.host`, `.port`, `.username`, `.password`, `.from_name`, `.from`, `.tls`, `.tls_mode` | Legacy SMTP settings accepted during migration to `notify.email`; use the canonical `notify.email` keys for new configuration. Passwords are moved into the protected secret file. |
| `scheduler.timezone`, `.catch_up_window`, `scheduler.{task}.enabled`, `.schedule` | Built-in scheduled jobs and their schedules. Each named task accepts `enabled`, `schedule`, and applicable retry settings. |
| `rate_limit.global_burst`, `.read`, `.write`, `.health`, `.strict`, `.auth_failures`, `.auth.login`, `.auth.password_reset`, `.auth.registration` | Always-on request limits. Each rule contains `requests` and `window` in seconds; anonymous traffic is counted per IP, valid bearer tokens per token, strict bearer actions per owner, and failed authentication per IP. |
| `limit.max_body_size`, `limit.max_active_requests`, `limit.read_timeout`, `limit.write_timeout`, `limit.idle_timeout` | HTTP request controls: 10MB body cap, CPU-scaled active-request cap (optional override 1–65,536), and 30s/30s/120s read, write, and idle timeouts. Invalid values warn and fall back to the documented defaults. |
| `web.ui.theme`, `web.cors` | Default UI theme (`dark`, `light`, or `auto`) and CORS policy. |
| `web.csrf.enabled`, `.token_length`, `.cookie_name`, `.header_name`, `.secure`, `.exempt_paths` | CSRF protection for cookie-authenticated frontend forms. API paths cannot be exempted through this setting. |
| `web.reports.rate_limit_per_minute`, `.rate_limit_per_ip_burst` | Shared browser-report token refill rate and per-IP burst capacity; defaults are 60 per minute and 10. |
| `web.csp.reports_enabled`, `.reports_sample_rate` | Enable CSP reporting directives and set the fraction of CSP reports logged; defaults are enabled and `1.0`. |
| `web.headers.nel.sample_rate` | Fraction of Network Error Logging reports sampled; defaults to `1.0`. |

## Metrics

Metrics settings live under `server.metrics` in `server.yml`. Prometheus,
Grafana, and Loki pull bearer tokens are service-specific secrets; generated
values are stored in `secrets.yml`. The Admin Metrics page masks credentials
as `xxxxx`. Loki push credentials and the push token are also stored as
secrets. The setting names below omit the `server.` prefix.

| Setting | Default | Purpose |
|---------|---------|---------|
| `metrics.enabled` | `true` | Mount the built-in metrics services and API aliases |
| `metrics.root.enabled` | `true` | Mount `/metrics[/{service}]` aliases |
| `metrics.allow_unauthenticated` | `false` | Skip all per-service bearer checks; only for firewalled internal deployments |
| `metrics.prometheus.token` | generated | Prometheus exposition bearer token, stored in `secrets.yml` |
| `metrics.grafana.token` | generated | Grafana dashboard bearer token, stored in `secrets.yml` |
| `metrics.loki.token.pull` | generated | Read-only Loki status bearer token, stored in `secrets.yml` |
| `metrics.include_system` | `true` | Include CPU, memory, and data-volume metrics |
| `metrics.include_runtime` | `true` | Include Go runtime metrics |
| `metrics.duration_buckets` | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | HTTP and SQLite write-wait histogram buckets in seconds |
| `metrics.size_buckets` | `[100, 1000, 10000, 100000, 1000000, 10000000]` | HTTP request and response size buckets in bytes |
| `metrics.loki.enabled` | `false` | Enable asynchronous outbound log delivery to Loki |
| `metrics.loki.url` | empty | Full HTTP(S) Loki push URL ending in `/loki/api/v1/push` |
| `metrics.loki.username`, `metrics.loki.password` | empty | Optional Loki basic authentication; password is secret |
| `metrics.loki.token.push` | empty | Optional Loki bearer credential; secret |
| `metrics.loki.tenant` | empty | Optional `X-Scope-OrgID` tenant value |
| `metrics.loki.environment` | empty | Bounded environment label attached to delivered records |
| `metrics.loki.debug` | `false` | Include debug-level records in outbound delivery |

Each monitoring endpoint requires its own `Authorization: Bearer <token>`
header. Tokens never belong in URLs. Empty Prometheus, Grafana, or Loki pull
tokens are generated during startup and persisted to `secrets.yml`; saving an
empty token in the Admin Metrics page also generates a replacement. The
unauthenticated exception bypasses all service token checks and should only be
used when network access is firewalled.

The Loki status endpoint reports `enabled`, `state`, `queue_depth`,
`last_success_at`, and `last_failure_code`; it does not expose log content,
URLs, tenant identifiers, credentials, or raw errors. Loki delivery is
asynchronous and uses a bounded local queue.

## Analytics tracking and consent

The `server.yml` configuration includes `server.privacy.consent`: banner
visibility, the message selected according to `data.sold`, policy link and
version, button labels, and the optional preferences link. The policy version
is recorded with account consent history and compliance audit events. The
signed-in `/users/consents` page shows the account's append-only history.

Analytics settings may be stored in `server.yml` or an operator drop-in. The
provider is disabled by default. Example for a
self-hosted Matomo instance:

```yaml
server:
  tracking:
    type: matomo
    id: "1"
    url: "https://analytics.example.com"
```

Optional analytics scripts are included only after a visitor consents to
analytics cookies and while `server.privacy.cookies.analytics_enabled` is
true. Disabling that category hides its consent toggle and suppresses provider
scripts, the tracking endpoint, and provider hosts in the Content Security
Policy. The same-origin
`/server/tracking.js` endpoint returns `404` without consent and on Tor or I2P
requests, so analytics requests do not leave an overlay network.

Provider identifiers and URLs are validated when configuration loads. The
server supports Google Analytics, Matomo/Piwik, Open Web Analytics, Fathom,
Plausible, Umami, Simple Analytics, and Cloudflare Web Analytics. Self-hosted
providers use `url`; cloud providers use their standard endpoint when `url` is
empty.

### CORS and trusted proxy origins

An empty `web.cors` disables cross-origin access. The default `*` value (or an
unset value) allows every origin without credentials; `DOMAIN` and learned
trusted-proxy hosts do not narrow that wildcard or build a CORS allow-list.
When `web.cors` names origins or keywords, the list includes those entries,
HTTPS origins from `DOMAIN`, and origins observed from trusted proxies. Listed
origins allow credentials. CSP `connect-src` is built from `DOMAIN` and learned
origins independently of the CORS policy. If a configured list resolves to no
valid origins, it allows no cross-origin requests rather than widening to `*`.

CORS preflights return `204` and allow `GET`, `POST`, `PUT`, `PATCH`, `DELETE`,
and `OPTIONS`. Allowed request headers are `Content-Type`, `Accept`,
`X-Requested-With`, `Authorization`, `X-CSRF-Token`, `X-XSRF-Token`,
`MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name`; preflight results are
cached for 24 hours.

Learned hosts are lowercased RFC 1123 domain names; IP literals and invalid
hosts are ignored. A host is refreshed at most once per minute, except that a
trusted-proxy scheme change updates its observation immediately. The stored
scheme is associated with each host, and the newest observation determines the
scheme used for URLs when no request is available. Hosts expire after 30 days
without observation, and the table retains at most 1,000 hosts.

The built-in scheduler includes `health_probe`, which refreshes cached
database, cache, disk, scheduler, and registered dataset checks every 30
seconds. Health requests read those results instead of probing the database,
data volume, or datasets. Task schedules and enablement are managed in the
administration Scheduler page.

SMTP credentials are not written into `server.yml`. The SMTP password is
stored in `{config_dir}/secrets.yml` with restricted permissions. The web
administration page redacts the password and indicates whether one is
configured. See [SMTP](examples/smtp.md) for relay behavior.

GeoIP downloads `origin-asn.mmdb`, `user-country.mmdb`, `dbip-city-ipv4.mmdb`,
and `dbip-city-ipv6.mmdb` from the ip-location-db GitHub releases on first run
and refreshes each file weekly. Before installation, each file is opened and
validated against its exact database type, metadata, and a known public-IP
lookup; upstream checksums are not used. Each database has its own
`{database}.last_updated` marker, so one failed download does not affect the
other files or their freshness. A dataset older than 21 days continues to be
used and only its health check degrades. Country codes are ISO 3166-1
alpha-2 values. `allow_countries` takes precedence over `deny_countries`;
leaving both empty allows all countries. Lookup failures and missing datasets
fail open, while authentication and authorization remain required. Private
and internal addresses are not looked up, and Tor requests skip GeoIP because
the visitor's address is not available to the server. Operators can manage
country lists and presets at `/server/{admin_path}/network/geoip`.

`server.security.allowlist` accepts IP addresses or CIDRs with a required
description. Administrators can add and remove database-backed entries at
`/server/{admin_path}/security/allowlist`; configuration entries remain
managed in `server.yml`. Allowlisted clients bypass blocklists, rate limits,
and GeoIP country filtering, while authentication remains required.

Blocklists always include the built-in `firehol_level1` IP source. Add
operator-managed HTTPS sources under `server.security.blocklists.extra_sources`
using an `id`, a `type` (`ip` or `domain`), a URL, and optional `enabled`.
Sources refresh daily; the last valid copy remains active when an update fails.
Manage source and enforcement settings at
`/server/{admin_path}/network/blocklists`. The default rejection response is
403; allowlisted requests bypass blocklist enforcement but still require
authentication.

The canonical frontend health route is `/server/healthz`. Set
`server.healthz.root.enabled: true` to mount `/healthz` as a direct alias;
the default is false. API health JSON is available at
`/api/{api_version}/server/healthz`, with dotted text at its `.txt` alias.

The I2P eepsite is disabled on bare metal and in VMs. Application containers
enable it by default; `I2P_ENABLED` seeds the first run and `--i2p=false` can
disable it at runtime. When enabled, the server prefers its own managed `i2pd`
process and otherwise tries the configured SAM bridge. The destination key is
stored under `{data_dir}/i2p/site` with mode `0600`; the generated `.b32.i2p`
address remains stable across restarts. Manage the provider at
`/server/{admin_path}/network/i2p`.

## Terminal output controls

`CASSOCIAL_OUTPUT_COLOR` and `CASSOCIAL_OUTPUT_EMOJI` control server output
preferences. Output styling requires a TTY. A non-empty `NO_COLOR` always
disables color and emoji; `TERM=dumb` blocks configured color and all emoji,
while `--color=on` may enable ANSI color alone.

## Database

SQLite is the default and stores the database under `{data_dir}/db/`. The
configuration accepts the `pgx`/`postgres`, `mysql`, and remote-only `libsql`
drivers (`turso` is an alias for `libsql`). On the first run, `DB_TYPE`,
`DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, and `DB_TOKEN` seed
separate connection settings when `DATABASE_URL` is unset. `postgresql` and
`pgsql` are aliases for `pgx`; `mariadb` is an alias for `mysql`; and
`DATABASE_DRIVER` is a deprecated alias for `DB_TYPE`. `DB_HOST` can be a
PostgreSQL or MySQL Unix socket using `unix:///...`; a SQLite absolute path or
`file:` URL infers SQLite when `DB_TYPE` is unset. PostgreSQL and MySQL DSNs
are built from their separate fields. The database password and libSQL token
are stored in `secrets.yml`. `DATABASE_URL` takes precedence over every
separate database variable, and saved settings remain authoritative after the
first run. A libSQL URL uses `libsql://` or
`https://`; self-hosted HTTP is accepted only for loopback or private-network
addresses. URL-carried `authToken`, `auth_token`, or `jwt` credentials move to
`secrets.yml` and are removed from the URL; all other libSQL URL query keys are
also removed with one warning that names the keys. For libSQL, `DB_HOST` and an
optional `DB_PORT` build the `libsql://` URL, and `DB_TOKEN` seeds its secret.
Back up the data directory before changing database settings. For libSQL,
database `ssl_ca`,
`ssl_cert`, and `ssl_key` settings are ignored; private CAs must be installed
in the host system trust store.

For a remote primary, Cassocial keeps the SQLite mirror under the configured
`db.cache.path`. A remote connection failure switches reads and writes to the
mirror, journals local writes, and displays degraded status in health and the
admin banner. Once the remote returns, the server replays the journal, records
conflicts while keeping the remote row, and performs a full mirror sync before
returning to normal operation. The mirror and journal must not be removed while
degraded.

## Web security

`web.csrf` controls protection for cookie-authenticated frontend forms. The
default is enabled with a 32-byte token, a `csrf_token` cookie, the
`X-CSRF-Token` header, and automatic `Secure` cookie selection based on the
request scheme. `exempt_paths` applies to frontend paths. API routes are
outside the frontend CSRF scope.

The browser Reporting API uses `/api/{api_version}/server/reports/{name}`.
Reports are rate-limited, sanitized, and written to `security.log` or
`server.log`, never to the database. Logs retain the full client IP address for
investigation and abuse blocking; access is restricted to administrators.

`web.security.report_url` is the first security.txt contact when configured; it
must be an absolute HTTPS URL without credentials or a fragment.
The optional instance report form and `contact.security.email` follow it.
`web.security.expires` defaults to `{1year}` and is rendered as an RFC 3339
expiry one year from the request; an explicit value must be RFC 3339.
`web.security.keyservers` lists bare host names used when publishing the
security PGP key. These values and the canonical security email are editable
from `/server/{admin_path}/web/security`.

## TLS and administration

TLS may use operator-provided certificate and key files or the automatic
certificate service for a domain the operator controls. The admin SSL page
edits manual certificate and key paths and the minimum TLS version (TLS 1.2 or
TLS 1.3). Certificate and private-key files belong in the configuration
directory with restrictive permissions.

Custom domains are configured under `features.custom_domains`. Defaults allow
five domains per user, apex domains and subdomains, require SSL, and expire
unverified claims after 24 hours. Wildcards are disabled by default. Set
`allow_apex`, `allow_subdomain`, or `allow_wildcard` only when the deployment
supports the corresponding DNS and certificate setup. `reserved` and
`blocked_patterns` reject domain claims by policy. Ownership is proven with a
random TXT value at `_verify.{domain}`. Custom-domain DNS provider credentials
and certificates are encrypted in the users database with the application
encryption key. Manage user domains at `/users/domains`; administrators can
review, suspend, renew, and remove domains at `/server/{admin_path}/domains`.
The built-in scheduler retries TXT verification every 15 minutes, renews
certificates with 30 days or fewer remaining at 04:00, and removes expired
unverified claims at 05:00. The schedules and enablement are configurable under
`scheduler.custom_domain_verification`, `scheduler.custom_domain_ssl_renewal`,
and `scheduler.custom_domain_cleanup`.

Server Admins can change the settings exposed by the current interface at
`/server/{admin_path}/settings` and SMTP at
`/server/{admin_path}/email`. Settings that affect listeners, database
connections, or TLS setup may require a restart.
