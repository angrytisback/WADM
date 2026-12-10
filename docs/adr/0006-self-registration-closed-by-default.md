# ADR 0006: Self-Registration Is Closed by Default

## Status

Accepted

## Context

Korgan accounts are accepted by the panel and mapped to a WADM role (`User` -> `Viewer`, `Admin`/`Superadmin` -> `Admin`). With open registration, anyone who can reach the panel and complete e-mail verification would obtain a `Viewer` session and see host telemetry. On a default install the mail provider is `console`, so verification links stay in the server log, which hid the exposure until SMTP is configured (typically for password reset).

## Decision

`POST /api/v1/auth/register` is refused with `403` (RFC 9457 body, `code: AUTH_FORBIDDEN`) unless `WADM_ALLOW_REGISTRATION` is truthy. The gate lives in the bridge (`src/korgan/bridge.rs`), not in the vendored Korgan crate, so the crate stays identical to upstream. The gate matches every spelling of the path that could still reach the handler (trailing or repeated slashes, `.`/`..`, percent-encoding, case). `GET /api/v1/auth/registration-status` reports the setting and the sign-in page hides *Create Account* unless it is open.

The `User -> Viewer` mapping is unchanged; it simply only applies to accounts that exist (bootstrap, CLI, or an opened registration).

## Consequences

- Safe default for an administration panel. Installs that depended on public sign-ups must set `WADM_ALLOW_REGISTRATION=1` (noted in the changelog).
- The E2E harness sets the variable; a lifecycle test covers the closed and open states.
- OAuth sign-up is not covered by this gate: it exists only when an administrator enables a provider.
- Korgan has no administrator "create user" endpoint, so with registration closed, additional IAM accounts come from bootstrap/CLI. Panel users are created from the Users page. A first-class admin invitation flow is part of ADR-0007.
