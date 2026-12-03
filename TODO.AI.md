# AI implementation backlog

Every item is project implementation or verification work. Defects in the
AI.md template itself belong only in the parent `TODO.SERVER.md`.

## Foundation and backend

- [ ] Complete PARTS 0–8: project/spec structure, approved dependencies, all platform paths, configuration validation and secrets, metadata, logging, server/client flags, and output conventions.
- [ ] Complete PARTS 9–15: server lifecycle, REST/Swagger/GraphQL API parity, API envelopes and validation, security headers, authentication/session/token storage, database schema initialization, networking, proxy/base-path behavior, TLS, and URL safety.
- [ ] Implement the PART 15 DNS-01 credential resource and admin form: encrypted write-only secrets, current-password confirmation, provider validation, audit names only, and status metadata.
- [ ] Split SQLite persistence into `server.db` and `users.db` per PART 10, and apply the required `srv_`/`usr_` table prefixes in cluster databases.
- [ ] Finish the canonical route migration using configurable `server.api_version` and `server.admin_path`; remove non-spec legacy aliases and keep generated API specifications in sync.
- [ ] Complete PART 6 debug diagnostics: protect every `/debug/*` path with the generated `server.token`, redact command-line arguments, render themed error output, and verify diagnostics in debug and non-debug modes.
- [ ] Complete GraphQL route/API synchronization, typed selectable read-result fields with reduced over-fetching, the themed same-origin GraphiQL assets and startup code, documentation, and end-to-end checks.
## Pages and product features

- [ ] Complete PARTS 16–18: all server-rendered pages and forms work with JavaScript disabled; accessibility, themes, and account/admin navigation follow the templates.
- [ ] Add the PART 16 Help-only PWA install section with static browser instructions, the hidden `beforeinstallprompt` action, standalone-mode hiding, and page-conformance coverage.
- [ ] Implement the debug-only, operator-token-protected `/debug/components` gallery with every shared and project component state, both themes, both text directions, and browser layout coverage.
- [ ] Complete the MCP contract: scope-correct OpenAPI tool listing and dispatch, audit source, optional progress SSE, binary responses, help-page conformance, and operator editing/reload of `server.pages.help.mcp` from `yaml.d/pages.yml`.
- [ ] Complete PARTS 19–25: scheduler, backup/restore, email, GeoIP, metrics, updates, audit/security, cluster, and administration workflows.
- [ ] Align PART 20 GeoIP downloads with the canonical ip-location-db assets and metadata; validate and refresh each database independently, track per-file freshness and size in admin status, and keep required attribution current.
- [ ] Complete PART 31: registry-driven i18n for every user-facing string, CLDR plural rules, locale selection and persistence, accessibility checks, and translated CLI/API/email/page content.
- [ ] Complete active PART 34: registration modes, user account lifecycle, profile privacy, user/session/token controls, OIDC/LDAP/SAML provider management and sign-in, and the first-login username-confirmation flow.
- [ ] Complete Regular User WebAuthn registration, recovery-key acknowledgement, discoverable login, MFA, passkey revocation, and the PART 11 reauthentication proof flow.
- [ ] Complete active PART 36: custom-domain verification, DNS safety, routing, certificates, ownership controls, and admin/user management.

## Client

- [ ] Complete required PART 33 CLI behavior: protected cross-platform `cli.yml`, token login and revocation, command coverage, output formats and exit codes, TUI, API-version discovery, cluster failover, and verified self-update.
- [ ] Keep client routes and command coverage aligned with the IDEA.md API inventory and generated API contract.

## Build, operations, and CI

- [ ] Complete PARTS 26–28: exact Makefile targets, all 8 OS/architecture builds for server and CLI, static CGO-free binaries, Docker images/compose files, runtime configuration, and container checks.
- [ ] Complete PARTS 29–30: required tests, coverage gates, linters, security checks, all provider workflows, documentation build, and generated OpenAPI/GraphQL artifacts.
- [ ] Add the PART 16 CSS architecture lint test over embedded project stylesheets using the specified pure-Go parser and all selector/token/layer rules.
- [ ] Expand the standalone E2E suite to cover every IDEA.md user-facing feature in named SSR, no-JavaScript, and full-browser scenarios; add the required full crawl, admin/user flows, theme/language checks, form validation/CSRF, error pages, and static asset checks.
- [ ] Verify GitHub, GitLab, Gitea, Forgejo, and Jenkins workflows against AI.md, including their real CI runs after push and resolution of failures.

## Documentation and final verification

- [ ] Bring README, MkDocs pages, API/CLI/config/admin/security/integrations/development guides, translation guidance, and examples into agreement with the implemented routes and behavior.
- [ ] Ensure all runtime HTML pages, templates, error/empty states, and emails use the required translations and server-side validation.
- [ ] Complete every applicable FINAL CHECKPOINT item in AI.md and confirm IDEA.md, SPEC.md, rule files, and project memory are current.
- [ ] Run the prescribed Docker-based formatting, tests, coverage gate, lint/security checks, MkDocs build, Docker build, and all-platform build after integrating the final changes; fix every failure before committing.
