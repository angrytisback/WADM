# WADM & Korgan IAM Unification — Architectural Proposal & Execution Blueprint

> **Status:** Proposed (Execution Blueprint for ADR-0007)
> **Supersedes (when completed):** [ADR-0001](adr/0001-dual-stack-actix-axum-korgan-bridge.md), [ADR-0007](adr/0007-identity-unification-and-single-http-stack-deferred.md)
> **Target Audience:** Implementing Agent / Principal Engineer

---

## 1. Current State & Problem Statement

WADM currently runs two separate identity engines and two separate HTTP frameworks inside a single binary:

1. **Dual Identity & Audit Systems:**
   - **WADM (`src/auth/`, `src/api/auth.rs`, `src/api/users.rs`, `src/audit/logger.rs`):** Stores users (`Viewer`, `Operator`, `Admin`), Argon2id hashes, TOTP secrets, revoked JTIs, and audit logs in `wadm.db`; issues HS256 JWTs signed by `.wadm_jwt_secret`.
   - **Korgan (`crates/korgan/`):** Stores users (`User`, `Admin`, `Superadmin`), Passkeys/WebAuthn, OAuth2 links, MFA, sessions, and a SHA-256 hash-chained audit ledger in `korgan.db` (or PostgreSQL + Redis); issues EdDSA (Ed25519) JWTs and `__Host-access_token` cookies.
   - **Bridge (`src/middleware.rs`):** Accepts both HS256 and EdDSA tokens, mapping `korgan::User -> wadm::Viewer` and `korgan::Admin | Superadmin -> wadm::Admin`. Because Korgan lacks an `Operator` role, Korgan-native users cannot hold the middle `Operator` tier.

2. **Dual HTTP Stacks:**
   - **Actix-Web 4 (`src/main.rs`, `src/api/*`, `src/proxy/*`):** Owns the TCP/TLS listener, serves `/api/*`, WebSockets (`/api/terminal/ws`, `/api/cluster/tunnel`), SSE (`/api/jobs/{id}/stream`), reverse proxy, and `rust-embed` SPA assets.
   - **Axum 0.8 (`crates/korgan/`):** Embedded in-process via `src/korgan/bridge.rs` (`tower::ServiceExt::oneshot`) for `/api/v1/*`, `/health*`, `/metrics`, `/.well-known/jwks.json`, and `/docs*`.

---

## 2. Target Architecture

- **Single Identity & Audit Engine:** `crates/korgan` becomes the sole source of truth for users, roles (`Viewer`, `Operator`, `Admin`, `Superadmin`), authentication (password, TOTP, Passkeys, OAuth2), sessions, and hash-chained audit logging.
- **Single HTTP Stack (Axum 0.8):** Consolidate onto **Axum 0.8 + Tokio + Hyper/Rustls** (removing `actix-web`, `actix-cors`, `actix-files`, `actix-ws`, `actix-multipart`, and `src/korgan/bridge.rs`).
  - *Why Axum over Actix-Web:* `crates/korgan` is already native Axum 0.8 (`tower` ecosystem, Rust 2024), has 200+ unit/integration tests bound to `axum::Router`, and `tower::Service` layers integrate cleanly with `reqwest`/`hyper` reverse proxying and `axum::extract::ws`.

---

## 3. Phased Execution Plan

Execute strictly in order. **Do not merge Phase 3 into Phase 1/2.** Each phase must pass all verification gates before starting the next.

### Phase 1 — Role Parity & Admin User Provisioning in `crates/korgan`

1. **Extend Korgan Roles (`crates/korgan/src/domain/entities/user.rs`):**
   - Expand `UserRole` to support `Viewer`, `Operator`, `Admin`, `Superadmin` (or `User` aliased/migrated to `Viewer`), preserving `can_manage` hierarchy (`Superadmin > Admin > Operator > Viewer`).
   - Add forward-only migrations in **both** `crates/korgan/migrations/` (PostgreSQL) and `crates/korgan/migrations_sqlite/` (SQLite).
   - Update `crates/korgan/src/adapters/inbound/http/middleware/` and `src/middleware.rs` so `Operator` maps 1:1 without losing middle-tier access.
2. **Admin User Lifecycle Endpoints:**
   - Add admin-only endpoints in Korgan (`/api/v1/admin/users` `POST`, `PATCH /{id}/role`, `DELETE /{id}`) so WADM administrators can create/update/delete panel users with specific roles even when public self-registration (`WADM_ALLOW_REGISTRATION=false`) is closed.
3. **Verification:** Keep `tests/korgan_admin_api.rs`, `tests/korgan_bridge.rs`, and `tests/security_hardening.rs` green. Add tests for `Operator` RBAC mapping via EdDSA JWT.

---

### Phase 2 — Identity, Setup & Audit Unification (Still on Bridge)

1. **First-Run Setup Unification:**
   - Point first-run setup (`/api/auth/setup/init`, `/api/auth/setup/confirm` or unified Korgan bootstrap) to create the initial `Superadmin` in Korgan while honoring `WADM_SETUP_TOKEN` / `.wadm_setup_token` (`0o600`, deleted after completion).
   - Keep `UserDatabase::purge_known_default_account` / legacy check invariants intact.
2. **WADM -> Korgan User Migration:**
   - On startup, if `wadm.db` contains a `users` table with rows not yet present in Korgan, migrate them idempotently into Korgan:
     - Preserve Argon2id password hashes directly (both crates use Argon2id).
     - Copy TOTP secrets/recovery state into Korgan's MFA store.
     - Map `wadm::UserRole` (`Viewer`, `Operator`, `Admin`) to the matching Korgan role.
     - Mark migrated records in `wadm.db` (or drop/archive after verification) so migration runs once.
3. **Frontend & Auth Flow Switch (`web/src/`):**
   - Switch panel login, user management (`UserManagement.tsx`), and 2FA/Passkey flows to Korgan `/api/v1/*` + `/api/v1/admin/users` endpoints using EdDSA JWTs / `__Host-access_token` cookies.
   - Maintain a **documented compatibility window** in `src/middleware.rs` for existing HS256 `wadm_token` clients if needed, then deprecate and remove `src/api/auth.rs` login/token issuance and `src/api/users.rs`.
4. **Audit Trail Consolidation:**
   - Route WADM control-plane audit events (`src/audit/logger.rs` callers) into Korgan's hash-chained audit port (`AuditRepository` / `EventWorker`) so `wadm korgan audit verify` covers all panel and IAM actions in one tamper-evident chain.

---

### Phase 3 — Single HTTP Stack Migration (Actix-Web 4 -> Axum 0.8)

1. **Shared AppState & Extractors:**
   - Replace Actix `web::Data<T>` with an Axum `WadmState` struct (holding `Arc` handles to `JobManager`, `ClusterHub`, `ProxyDatabase`, `SslDatabase`, `DnsService`, `PluginManager`, and `korgan::AppState`).
   - Implement Axum `FromRequestParts` extractors equivalent to `AuthenticatedUser`, `RequireViewer`, `RequireOperator`, `RequireAdmin` (`src/auth/models.rs`), preserving `extract_client_ip` (`peer_addr()` default, rightmost `X-Forwarded-For` only when `WADM_TRUST_PROXY=1`).
2. **Handler & Middleware Migration:**
   - Migrate `src/api/*.rs` handlers to Axum `Router` groups (`/api/apps`, `/api/dns`, `/api/ssl`, `/api/files`, `/api/docker`, `/api/services`, `/api/packages`, `/api/firewall`, `/api/db`, `/api/cluster`, `/api/plugins`, `/api/logs`, `/api/system`, `/api/korgan`).
   - Migrate WebSockets (`src/api/terminal.rs`, `src/cluster/hub.rs`) from `actix-ws` to `axum::extract::ws::WebSocketUpgrade` (preserve WebSocket subprotocol echo, PTY resize bounds `1..=500` x `1..=200`, bounded `mpsc::channel(256)`, and child process reaping).
   - Migrate SSE (`src/jobs/mod.rs` / `src/api/jobs.rs`) to `axum::response::Sse`.
   - Migrate `src/proxy/mod.rs` (`rust-embed` SPA fallback + panel-only CSP header) and `src/proxy/service.rs` (reverse proxy with RFC 9110 hop-by-hop and spoofable header stripping).
3. **Listener & Bridge Removal:**
   - Serve the unified `axum::Router` directly over Tokio + `axum-server` / `tokio-rustls` (preserving dual HTTP/HTTPS and `reload` / ACME cert handling).
   - Nest `korgan::adapters::inbound::http::build_router_without_cors` directly into the root Axum router.
   - Delete `src/korgan/bridge.rs` and remove `actix-web`, `actix-cors`, `actix-files`, `actix-ws`, `actix-multipart`, `actix-http` from `Cargo.toml`.

---

## 4. Non-Negotiable Invariants & Verification Gates

Every phase **must** preserve:
- **Zero-Panic Policy (ADR-0003):** No `unwrap()` or `expect()` on runtime/fallible paths in `src/` or `crates/korgan/src/`.
- **SQLite Hygiene:** Any SQLite connection must use `WAL`, `synchronous = NORMAL`, and `busy_timeout = 5000`.
- **Security Hardening (`tests/security_hardening.rs`):**
  - File API denylist + `WADM_FILE_ROOTS` confinement.
  - `WADM_ALLOW_REGISTRATION` closed by default.
  - `/metrics` loopback-only unless `WADM_METRICS_PUBLIC=1`.
  - Hardened CORS (`src/korgan/cors.rs`) and panel-only CSP.
  - Path traversal rejection on normalized/percent-decoded paths.

### Required Commands After Each Phase
```bash
cargo fmt --check
SQLX_OFFLINE=true cargo clippy --workspace --all-targets -- -D warnings
SQLX_OFFLINE=true cargo test --workspace --all-targets
cd web && npm run lint && npx vitest run --pool=threads && npm run build
./tests/e2e_korgan/run_e2e.sh
```
