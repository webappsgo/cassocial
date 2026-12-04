# AI implementation backlog

Every item is project implementation or verification work. Defects in the
AI.md template itself belong only in the parent `TODO.SERVER.md`.

## Foundation and backend

- [ ] Complete PARTS 0–8: project/spec structure, approved dependencies, all platform paths, configuration validation and secrets, metadata, logging, server/client flags, and output conventions. Implement the missing `server.cache` configuration model and DB/cache secret load path, including Unix socket hosts saved as `host` so cache credentials still apply, plus the AI.md-supported database drivers, before completing first-run connection seeding. Then parse `DB_*`/`DATABASE_URL` and `CACHE_*`/`CACHE_URL` only when `server.yml` is absent, implement URL-vs-separate-setting precedence and driver inference, persist credentials in `secrets.yml`, and prove later environment changes cannot override saved settings. `APPLICATION_*`, `I2P_ENABLED`, and `SMTP_*` now seed only on first run and no longer override saved values at runtime, but the legacy startup code still moves settings into generated `yaml.d/` files; implement the AI.md `server.yml`/`server.d/` model and keep first-run values in their specified files.
- [ ] Complete PARTS 9–15: server lifecycle, REST/Swagger/GraphQL API parity, API envelopes and validation, security headers, authentication/session/token storage, database schema initialization, networking, proxy/base-path behavior, TLS, and URL safety.
- [ ] Complete PART 11 route discovery: migrate every `rt.h("METHOD path", handler)` call to a full explicit Route declaration (Method, Path, Kind, Auth, Listed, Internal, MountedWhen, Request, Response, Primary, Message, Binary); remove path-based metadata inference and OpenAPI enrichment, then generate OpenAPI, llms.txt, and text serialization from those declarations. Finish llms runtime sections, safe file overrides, and conditional responses.
- [ ] Implement PART 14 content negotiation across API and frontend routes: `.txt` API variants, exact `Accept` parsing and priority, HTTP-tool/text-browser detection, paired JSON representations, binary-route handling, and conformance tests/docs.
- [ ] Implement the PART 11 installation-secret rotation service with seven-day previous-secret validation, PGP private-key rebasing, shared CLI/admin confirmation and audit, staged crash recovery, and startup migration.
- [ ] Apply the current GraphQL mapping contract: derive unique fields, arguments, output types, and error extensions from OpenAPI; generate and commit `src/graphql/schema.graphql`; and fail tests when the generated schema drifts. Add the required deterministic OpenAPI generator and committed `src/swagger/openapi.json`, compare both generated candidates under the project run directory before embedding them, and serve the embedded specs at runtime.
- [ ] Implement the dual-port listener contract consistently across `server.port`, `PORT`, `--port`, privileged binding, HTTP/HTTPS startup, health URLs, CLI output, and container configuration.
- [ ] Replace the session-only first-run setup flow with the durable, one-time setup-token lifecycle and its rotation, expiry, and audit contracts.
- [ ] Implement the PART 15 DNS-01 credential resource and admin form: encrypted write-only secrets, current-password confirmation, provider validation, audit names only, and status metadata.
- [ ] Split SQLite persistence into `server.db` and `users.db` per PART 10, and apply the required `srv_`/`usr_` table prefixes in cluster databases.
- [ ] Implement libSQL/Turso persistence per AI.md: normalize URL-carried tokens into `secrets.yml`, remove all query parameters from libSQL URLs before driver use, reject unsafe public HTTP hosts, and handle the database `ssl_ca` system-trust-store rule without exposing tokens.
- [ ] Finish the current year-2038 database contract: complete per-driver epoch/date-time schema and writes, handle older MySQL/MariaDB versions without relying on out-of-range `UNIX_TIMESTAMP()`, and run the required 2040 and year-9999 round-trip migrations against every supported database driver.
- [ ] Migrate existing account-row TOTP secrets and backup codes into the canonical `totp_secrets` and `recovery_keys` stores without data loss; remove the legacy fields/tables and integrate encrypted values with encryption-key rotation.
- [ ] Align WebAuthn and reauthentication persistence with AI.md table contracts: `webauthn_challenges`/`usr_webauthn_challenges` and `reauth_proofs`/`usr_reauth_proofs`, with single-use bound proofs.
- [ ] Keep the server available in maintenance mode when configured database URLs are invalid or unreachable; serve maintenance and health routes, and require restart to apply corrected database settings without swapping the active database during hot reload.
- [ ] Implement `srv_config.revision` per-key compare-and-swap writes and increment `srv_config_meta.version` in the same transaction; sync mirrored asset rows and tombstones through the same revision contract.
- [ ] Finish the canonical route migration using configurable `server.api_version` and `server.admin_path`; remove non-spec legacy aliases and keep generated API specifications in sync.
- [ ] Complete PART 6 debug diagnostics: protect every `/debug/*` path with the generated `server.token`, redact command-line arguments, render themed error output, and verify diagnostics in debug and non-debug modes.
- [ ] Complete GraphQL route/API synchronization, typed selectable read-result fields with reduced over-fetching, the themed same-origin GraphiQL assets and startup code, documentation, and end-to-end checks.
- [ ] Finish the admin restart contract across every supported service manager: exact `RESTART` confirmation, `202` with exit code 75 only when supervised, `409 NO_SUPERVISOR` otherwise, accurate active-manager detection on every OS, and the `server.restart_requested` audit event.
## Pages and product features

- [ ] Complete PARTS 16–18: all server-rendered pages and forms work with JavaScript disabled; accessibility, themes, and account/admin navigation follow the templates. Inventory every Cassocial page/action in IDEA.md and implement the full AI.md+IDEA.md-to-router+PageRegistry drift test; the current IDEA page test only verifies listed routes exist in the router.
- [ ] Complete `server.branding.content` with the specified localized `format`/`body` model, sanitized header/footer fragments, and Markdown/plain-text page content; render `branding.content.header` as the final public-header child after `.site-header-actions`.
- [ ] Complete the current health contract: emit database/cache fallback features when applicable and render all specified health-page fields, status values, and copy controls from the canonical API response.
- [ ] Complete privacy configuration validation at load and hot reload with per-key fallback/warnings and exact cookie keys; complete CSP/browser-report ingestion while retaining the real client IP as required by the current AI.md rule.
- [ ] Implement the PART 12 and PART 16 site announcement feature end to end: `web.announcements` config, Server Admin/API controls, scheduling, dismissals, localized public banner, and no-JavaScript behavior.
- [ ] Add rendered-page conformance tests for toast-region placement, configured duration attributes, and client behavior.
- [ ] Implement the debug-only, operator-token-protected `/debug/components` gallery with every shared and project component state, both themes, both text directions, and browser layout coverage.
- [ ] Complete the MCP contract: scope-correct OpenAPI tool listing and dispatch, audit source, optional progress SSE, binary responses, help-page conformance, and operator editing/reload of `server.pages.help.mcp` from `yaml.d/pages.yml`.
- [ ] Record and automatically disclose every enabled third-party service with purpose, data sent, policy URL, and failure mode, including operator-selected SMTP, DNS, and identity providers.
- [ ] Complete PARTS 19–25: scheduler, backup/restore, email, GeoIP, metrics, updates, audit/security, cluster, and administration workflows; add the PART 10 `cluster_prune` scheduler task; finish PART 17 `server.logs` configuration, per-log compression/retention, audit-chain anchors, and rotation permissions (the scheduler handler and default rotation boundaries are now wired).
- [ ] Complete PART 24 release selection for stable SemVer, beta timestamp, devel publication-time, running-build comparison, and per-release `defer_days` eligibility.
- [ ] Complete PART 24 durable update-check state and connect scheduled checks, manual `--update check`, and `--status` without replacing last-good state on failures.
- [ ] Complete PART 24 Server Admin update surfacing: idempotent per-version Notification Center/email events, dismissible persistent admin banner, and no update status on public pages.
- [ ] Complete PART 24 verified staged auto-install, privilege rules, restart/re-exec, readiness confirmation, rollback, and failure notifications; until then `auto_install` must fail safely without modifying the binary.
- [ ] Implement cluster configuration and secrets synchronization: encrypted cluster-wide `srv_secrets` storage and materialization into each node's `secrets.yml`; generated `server.d/cluster.yml` as the shared-settings cache/backup; database-outage read-only fallback to the last valid cluster cache; and the latest remote/local SQLite mirror authority and replay rules. Also verify portable `srv_cluster_state` storage and implement cluster joining with hostname-bound join tokens, persisted label/creator/creator-node metadata, configured existing-node admin path, atomic `used_by` update beside the joining node's identity row, and no secrets in bootstrap responses.
- [ ] Make GeoIP always active with no enable/disable setting; align downloads with canonical ip-location-db assets and metadata, validate and refresh each database independently, track per-file freshness and size in admin status, and keep attribution current.
- [ ] Complete PART 31: registry-driven i18n for every user-facing string, CLDR plural rules, locale selection and persistence, locale-specific `format.datetime` rendering with `auto` date/time preference defaults, accessibility checks, and translated CLI/API/email/page content.
- [ ] Align persisted date/time preference defaults and controls with locale-driven `auto`; derive the `security.txt` `Preferred-Languages` header from configured locales; resolve localized branding tagline/description across health, metadata, `llms.txt`, and manifest output.
- [ ] Complete active PART 34: registration modes, user account lifecycle, profile privacy, user/session/token controls, OIDC/LDAP/SAML provider management and sign-in, and the first-login username-confirmation flow.
- [ ] Align the Regular User identifier and foreign-key model with PART 10/PART 34 (`users.id INTEGER PRIMARY KEY AUTOINCREMENT`), migrating current string IDs and every dependent account table/API/session safely.
- [ ] Implement PART 34 invite persistence and lifecycle for regular users and Server Admins: hashed one-time codes, role/username binding, expiration, use limits, generic invalid/expired responses, transactional acceptance, revocation, and retained history.
- [ ] Complete Regular User WebAuthn registration, recovery-key acknowledgement, discoverable login, MFA, passkey revocation, and the PART 11 reauthentication proof flow; route enrollment, login, acknowledgement, and recovery through the canonical stores with required prefixed variants.
- [ ] Implement the PART 34 compliance data export and deletion request lifecycle, including proof consumption for export, deletion, and cancellation; encrypted export files, worker recovery and retention, cooling-off cancellation, ownership safeguards, opaque status capabilities, and complete owned-record handling.
- [ ] Complete manual Windows self-update for a same-user-owned binary and owner-writable install directory without elevation or an SCM service; define its durable per-user readiness and recovery path consistently with the unresolved AI.md ownership gap in `TODO.SERVER.md`.
- [ ] Complete active PART 36: custom-domain verification, DNS safety, routing, certificates, ownership controls, and admin/user management.

## Client

- [ ] Complete required PART 33 CLI behavior: protected cross-platform `cli.yml`, token login and revocation, command coverage, output formats and exit codes, TUI, API-version discovery, cluster failover, and verified self-update.
- [ ] Keep client routes and command coverage aligned with the IDEA.md API inventory and generated API contract.

## Build, operations, and CI

- [ ] Complete PARTS 26–28: exact Makefile targets, all 8 OS/architecture builds for server and CLI, static CGO-free binaries, Docker images/compose files, runtime configuration, and container checks.
- [ ] Complete PARTS 29–30: required tests, coverage gates, linters, security checks, all provider workflows, documentation build, and generated OpenAPI/GraphQL artifacts.
- [ ] Expand the standalone E2E suite to cover every IDEA.md user-facing feature in named SSR, no-JavaScript, and full-browser scenarios; add the required full crawl, admin/user flows, theme/language checks, form validation/CSRF, error pages, and static asset checks. One initial run timed out navigating the full-browser admin flow to the notification center; the focused test and two complete reruns passed. The runner now verifies Chromium readiness before starting browser tests; retain the original timeout for flake tracking while completing the remaining scenario coverage.
- [ ] Verify GitHub, GitLab, Gitea, Forgejo, and Jenkins workflows against AI.md, including their real CI runs after push and resolution of failures.

## Documentation and final verification

- [ ] Bring README, MkDocs pages, API/CLI/config/admin/security/integrations/development guides, translation guidance, and examples into agreement with the implemented routes and behavior.
- [ ] Ensure all runtime HTML pages, templates, error/empty states, and emails use the required translations and server-side validation.
- [ ] Complete every applicable FINAL CHECKPOINT item in AI.md and confirm IDEA.md, SPEC.md, rule files, and project memory are current.
- [ ] Run the prescribed Docker-based formatting, tests, coverage gate, lint/security checks, MkDocs build, Docker build, and all-platform build after integrating the final changes; fix every failure before committing.
