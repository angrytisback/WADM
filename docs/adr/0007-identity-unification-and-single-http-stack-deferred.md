# ADR 0007: Identity Unification and a Single HTTP Stack Are Deferred

## Status

Accepted (revisit when the criteria below are met)

## Context

Two decisions were repeatedly raised during audits and are recorded here with the conditions under which they should be revisited.

**Two identity systems.** WADM keeps its own users (Argon2id, TOTP, HS256 JWT, `wadm.db`) next to Korgan (passkeys, OAuth, EdDSA JWT, sessions, `korgan.db`). `src/middleware.rs` accepts either and maps the Korgan role to a WADM role. Korgan only has `User`, `Admin` and `Superadmin`; it has no `Operator`, so the middle WADM tier has no Korgan equivalent. Audit trails, MFA and session revocation exist twice.

**Two HTTP stacks.** Korgan is an Axum router embedded in the Actix application through an in-process bridge (ADR-0001).

## Decision

Neither is changed now. Both are large, user-invisible migrations whose blast radius is wide, and the right shape depends on where the product goes next.

When identity is unified, the intended path is incremental:

1. Add roles beyond `User/Admin/Superadmin` to Korgan's domain (at least `Viewer` and `Operator`) with a migration, and an administrator "create/invite user" endpoint.
2. Make the panel's login use Korgan and import existing WADM users (password hashes can be verified once and re-hashed; TOTP secrets copied) while `wadm-auth.json`/`wadm_token` clients keep working through a compatibility window.
3. Retire the HS256 path and the duplicated audit trail.

The Actix/Axum merge should follow, not precede, that work: moving handlers to a single framework is safest once the characterization (27), security-hardening, bridge and 232-test E2E suites guard behavior.

## Consequences

- No behavior change and no migration risk today; the cost of two stacks (build time, binary size, two middleware models) is accepted.
- Triggers to revisit: a requirement for passkey/OAuth/step-up on panel logins, per-capability roles, multi-tenant or SSO deployments, or measurable build/maintenance pain from the dual stack.
