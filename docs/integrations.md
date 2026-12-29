# Integrations

Cassocial supports SMTP delivery, OIDC/LDAP/SAML browser and API
authentication, managed external identity providers, standard browser
discovery endpoints, OpenAPI, a public read-only GraphQL API, and signed
outbound webhook delivery. Android App Links and Apple Universal Links are not
implemented.

## SMTP email

SMTP supports email verification, password recovery, and notification mail.
Settings use the canonical `notify.email.*` keys in `server.yml`; the SMTP
password is stored separately in `{config_dir}/secrets.yml`.

Server Admins can review and update SMTP settings at
`/server/{admin_path}/email`. The JSON API is:

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/{api_version}/server/{admin_path}/email/config` | Read SMTP settings without returning the password |
| `PUT` | `/api/{api_version}/server/{admin_path}/email/config` | Update SMTP settings |
| `POST` | `/api/{api_version}/server/{admin_path}/email/test` | Test the configured relay |

The SMTP password is never echoed in the configuration response. For
autodetection, TLS modes, and environment variables, see the
[SMTP example](examples/smtp.md) and [Configuration](configuration.md).

## OpenID Connect (OIDC)

OIDC providers are configured under `server.auth.oidc` in `server.yml` (or
the corresponding account configuration drop-in). The family and each
provider must be enabled. The Server Admin panel at
`/server/{admin_path}/security/auth/oidc` supports provider CRUD, connection
checks, and group-mapping checks. The JSON API is under
`/api/{api_version}/server/{admin_path}/security/auth` and returns redacted
provider settings. Configure client secrets through the protected secrets
configuration; settings output does not return them.

```yaml
server:
  auth:
    oidc:
      enabled: true
      providers:
        - name: example
          enabled: true
          display_name: Example Login
          issuer: https://identity.example
          client_id: cassocial
```

Store the provider secret in `{config_dir}/secrets.yml`, with mode `0600`:

```yaml
server:
  auth:
    oidc:
      providers:
        - name: example
          client_secret: REPLACE_WITH_PROVIDER_SECRET
```

The provider name must match the entry in `server.yml`. The server keeps
provider secrets in the protected secrets file rather than returning them in
settings output.

The server discovers provider endpoints from issuer metadata. Configure scopes,
PKCE, state and nonce checks, account registration, claims mapping, and role
mapping per provider. `auto_register` defaults to `false`; enable it only when
Regular User accounts should be created on first login. New external accounts
use the first-login username confirmation flow. Server Admin and Regular User
accounts remain separate, and a role mapping alone never grants Server Admin
access. New provisioning requires an email claim mapped to the local account
email. A provider without email is unsupported for new provisioning unless it
is changed to emit an email claim; an already linked account keeps its local
email when later logins omit that claim.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/server/auth/oidc/{provider}` | Begin browser login |
| `GET` | `/server/auth/oidc/{provider}/callback` | Validate the provider response and complete browser login |
| `GET`, `POST` | `/server/auth/external/username` | Choose a username when first-login confirmation is required |
| `POST` | `/server/auth/oidc/{provider}/backchannel-logout` | Accept enabled OIDC back-channel logout notifications |
| `GET` | `/api/{api_version}/server/auth/oidc/{provider}` | Begin native-client login; returns a browser redirect URL and request ID |
| `POST` | `/api/{api_version}/server/auth/oidc/{provider}/callback` | Exchange the completed browser login for a session; returns `202` while pending |
| `POST` | `/api/{api_version}/server/auth/external/username` | Complete API-mode first-login username confirmation; `request_id` is the transaction proof, with optional one-time `code` |

Browser and API logout revoke the Cassocial session. When provider
RP-initiated logout is enabled and the provider exposes a valid end-session
endpoint, browser logout also redirects to the identity provider. API-mode
login uses a short-lived server-side transaction; the native client opens the
returned URL in a system browser and then polls the callback exchange endpoint.
Provider administration is also available through the JSON admin API under
`/api/{api_version}/server/{admin_path}/security/auth`.

## LDAP

LDAP providers are configured under `server.auth.ldap` and managed at
`/server/{admin_path}/security/auth/ldap`; the JSON admin API uses the same
`/api/{api_version}/server/{admin_path}/security/auth` base as OIDC. Provider
settings support multiple named directories, custom user filters and
attribute mappings, admin and regular-user group mappings, failover servers,
TLS modes, service-account pooling, paged searches, optional referrals, and
optional nested Active Directory groups. Service-account passwords belong in
the protected secrets file. Plain LDAP and disabled certificate verification
are accepted only for loopback testing. The admin connection check performs a
live bind and sample lookup without creating a login session.

`GET /api/{api_version}/server/auth/ldap` lists enabled provider names.
`POST /api/{api_version}/server/auth/ldap/{provider}` accepts a JSON
`username` and `password` for API login; browser login posts the same
credentials to `/server/auth/ldap/{provider}`. Failed credentials are
throttled per identity, separately from service-account bind backoff.

## SAML 2.0

SAML providers are configured under `server.auth.saml` and managed at
`/server/{admin_path}/security/auth/saml`, with CRUD and connection/group
checks available from the JSON admin API. Provide HTTPS IdP metadata URL or
inline metadata XML. The SP publishes metadata at
`/server/auth/saml/{provider}/metadata`; the Admin page can download the SP
certificate and metadata, inspect certificate fingerprint/expiry, rotate a
generated certificate, or upload a matching certificate/key pair. Generated
private keys are stored encrypted. The admin API endpoint
`POST /api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}/certificate`
accepts JSON `{ "mode": "generate" }` or multipart upload fields `mode`,
`certificate`, and `private_key`; a mismatched or invalid upload is rejected.
SAML assertions must be signed and pass
issuer, audience, destination, recipient, time-window, request-state, and
replay checks. Persistent NameID is used as the stable external ID; otherwise
map a separate immutable `external_id` attribute. SLO supports SP and IdP
initiated logout when enabled.

Browser login starts at `/server/auth/saml/{provider}` and returns through
`POST /server/auth/saml/{provider}/acs`. API clients request a browser URL at
`GET /api/{api_version}/server/auth/saml/{provider}`, then poll
`POST /api/{api_version}/server/auth/saml/{provider}/exchange` with the
returned `request_id`. Pending first-login username confirmation is completed
through the shared external username endpoint. API logout uses the provider's
`POST /api/{api_version}/server/auth/saml/{provider}/slo`; the IdP callback is
`/server/auth/saml/{provider}/slo/callback`.

When a provider does not supply a usable email claim/attribute, new account
provisioning is rejected because local accounts require an email address.
Existing linked identities can still authenticate if the provider later omits
email; the stored local email is retained. Configure the IdP to emit a
trustworthy email to enable first-login provisioning.

## Discovery endpoints

| Path | Status |
|------|--------|
| `GET /api/{api_version}` | Available — API version, public origins, exposed overlay addresses, and checksum-verified CLI release metadata |
| `GET /cli/binaries/{filename}` | Available — serves a provisioned CLI binary after SHA-256 verification; public by default, optionally bearer-protected |
| `GET`, `HEAD /robots.txt` | Available |
| `GET`, `HEAD /sitemap.xml` | Available |
| `GET /manifest.json` | Available — PWA manifest |
| `GET /sw.js` | Available — build-stamped service worker |
| `GET`, `HEAD /.well-known/security.txt` | Available |
| `GET`, `HEAD /.well-known/pgp-key.asc` | Available when the security PGP key exists |
| `GET`, `HEAD /.well-known/openpgpkey/hu/{hash}`, `GET`, `HEAD /.well-known/openpgpkey/policy` | Available when the key exists and the security contact domain matches the validated request host |
| `GET`, `HEAD /.well-known/llms.txt`, `GET`, `HEAD /llms.txt` | Available — generated from configured branding, active API routes, and operator-authored sections; admin and metrics routes are omitted |
| `GET /server/docs/swagger` | Available — OpenAPI UI |
| `GET /api/{api_version}/server/swagger` | Available — OpenAPI document |
| `GET /server/docs/graphql` | Available — GraphiQL UI |
| `GET`, `POST /api/{api_version}/server/graphql` | Available — public read-only GraphQL endpoint |

The direct unversioned aliases `/api/swagger` and `/api/graphql` use the same
handlers as their configured-version endpoints. GraphQL exposes anonymous
public reads only and does not forward cookies or bearer
credentials. Field names, arguments, typed results, and REST error extensions
follow the OpenAPI operation contract. Binary downloads remain available
through REST and are not GraphQL fields.

## Other integrations

- **Webhooks:** configured outbound webhooks deliver signed notification
  summaries for the admin, security, abuse, and general contact roles. Delivery
  uses a durable outbox with scheduled retries; webhook payloads omit report
  bodies, contact details, and application URLs. The admin notification page
  can send a sample through each configured transport.
- **Android App Links and Apple Universal Links:** not implemented.
- **Federation and ActivityPub:** not implemented.
- **Tor:** the server checks for Tor at startup and attempts to start its
  managed hidden service when available. The onion address is published only
  when `tor.enabled` and `tor.expose` are enabled.
- **I2P:** when enabled, the server prefers a dedicated `i2pd` process and
  falls back to an existing SAM bridge. The server persists its own destination
  key and serves the eepsite through a separate loopback listener. The optional
  address can be exposed through autodiscovery when `server.i2p.expose` is on.

## Short links

Short links are a Cassocial feature. An authenticated Regular User creates one
at `POST /api/{api_version}/users/shortlinks`; public redirects use
`GET /s/{code}`. The API requires a profile ID when creating a short link.

Cassocial works with local accounts and without SMTP. When no working relay is
available, email-dependent account flows cannot deliver messages.
