# Project Audit

Started: 2026-12-06

## Pass 1: Security
- [ ] User/org namespace collision checks are not consistently enforced across every regular-user and organization creation path (`TODO.AI.md`; AI.md PARTS 34–35).

## Pass 2: Code Quality
- [ ] The role migration and lifecycle have only been exercised against SQLite; supported PostgreSQL and MySQL/MariaDB migration, seed persistence, role deletion, and assignment behavior still need integration verification (AI.md PART 34 database contract).

## Pass 3: Logic
- [ ] Fresh user schema and legacy-ID migration remain out of alignment with the canonical INTEGER ID / foreign-key contract (AI.md PART 34 canonical user schema requirements; `TODO.AI.md`).
- [ ] Account-management detail/update/delete routes remain at `/users/{id}`. PART 34 requires user listing/creation at `/users` and moderation actions under `/moderation/users/{id}`; disable, enable, session revocation, role assignment, password reset, and soft-delete behavior are not mounted in the moderation family (`src/server/handler/router.go`; AI.md 23080 and 67460–67479).
- [ ] Public registration and the direct admin activation path have not been reconciled with the full PART 34 registration modes and activation lifecycle, including all configuration modes, login state, and lifecycle policy (`src/server/handler/auth_handlers.go`; `src/server/handler/admin_user_creation.go`; AI.md PART 34).

## Pass 4: Documentation
- [ ] API/admin docs were updated for account creation, but the complete required moderation route family and response/error contracts are not documented as implemented (`docs/api.md`, `docs/admin.md`; AI.md 67460–67479).
- [ ] README, MkDocs pages, CLI/config/security/integrations/development guides, and examples still require full verification against current implementation; `TODO.AI.md` retains this as open work.

## Pass 5: Spec Compliance
- [ ] PART 34 remains incomplete: moderation, invite lifecycle, WebAuthn/MFA/recovery, provider flows, first-login username confirmation, and complete account lifecycle remain open (`TODO.AI.md`; AI.md PART 34).
- [ ] PART 36 custom-domain verification, DNS safety, routing, certificates, ownership controls, and admin/user management remain unimplemented (`TODO.AI.md`; AI.md PART 36).
- [ ] Whole-spec compliance is not established: `TODO.AI.md` still tracks incomplete requirements across PARTS 0–37, including APIs, database/cluster, UI, admin, scheduler, GeoIP, metrics, backup, updates, client, CI/CD, documentation, and final checkpoint.

## Pass 6: Code Flow Trace
- [ ] Admin creation preflights origin and creates activation state, but delivery/audit/error handling and the new lifecycle have not been traced end to end through every auth/session/token path and supported database driver (`src/server/handler/admin_user_creation.go`; `src/server/store/user_activation.go`; AI.md PART 34).
- [ ] Required API/route/OpenAPI/client documentation parity remains open; route registration still uses legacy aliases and path-based route metadata (`src/server/handler/router.go`; `TODO.AI.md`; AI.md PARTS 11, 14, and 34).

## Completed
- Admin account activation: targeted store/handler tests, full Go test suite, full Go lint, and eight-platform server/CLI cross-build passed in the primary session; do not remove this audit file until all findings above are resolved and committed.
