# WADM (Web Administration for Linux) — Architecture Reference (Single Source of Truth)

> **Version:** v0.99.0 (with embedded Korgan IAM v0.26.1)
> **Workspace:** Cargo workspace (`wadm` Rust 2021 / Actix-Web 4 + `crates/korgan` Rust 2024 / Axum 0.8 + `web/` React 19 / Vite 7 SPA via `rust-embed`)
> **Updated:** 2026-12-17

---

## 1. System Topology

WADM compiles into a single native Linux binary (`wadm`) serving:
1. **WADM Control Plane API (`/api/*`)** — Actix-Web 4 handlers for hardware telemetry, maintenance, package/service/firewall/Docker/database administration, isolated per-site web hosting (`src/sites/`), per-user UI layout preferences (`/api/ui/preferences`), filesystem explorer, Web TTY (`portable-pty` + `actix-ws`), cluster federation, out-of-process plugins, and native Rustls TLS/ACME.
2. **Embedded Korgan IAM Engine (`/api/v1/*`, `/health*`, `/metrics`, `/.well-known/jwks.json`, `/openapi.json`, `/api-docs/openapi.json`, `/docs`)** — Axum 0.8 router mounted in-process via `src/korgan/bridge.rs` (`tower::ServiceExt::oneshot`) before `.default_service(...)`.
3. **WADM Korgan Admin/Ops API (`/api/korgan/*`)** — Admin-only endpoints (`status`, `bootstrap`, `audit/verify`, `audit-logs`, `users/{id}/unlock`) and CLI subcommands (`wadm korgan ...`).
4. **Embedded React 19 SPA (`web/dist` via `rust-embed`) & Internal Reverse Proxy (`src/proxy/`)** — Serves panel UI with panel-only CSP headers and reverse-proxies deployed App Store services bound strictly to localhost/internal networks.

---

## 2. Workspace Layout

```text
wadm/
├── Cargo.toml                      # Workspace manifest (members = [".", "crates/korgan"])
├── Dockerfile                      # Multi-stage build (Rust musl builder + Debian-slim runtime)
├── ARCHITECTURE.md                 # This document (Single Source of Truth)
├── docs/                           # User guide, internals, API reference, glossary, ADRs
├── crates/korgan/                  # Integrated Korgan IAM crate (Rust 2024, Axum 0.8)
│   ├── migrations/                 # PostgreSQL migrations
│   ├── migrations_sqlite/          # Embedded SQLite migrations
│   └── src/                        # Domain, application, workers, PG+Redis & SQLite+Memory adapters
├── src/
│   ├── main.rs                     # Entry point, CLI, dual-stack HTTP/TLS server, CSP & security headers
│   ├── lib.rs                      # Library crate exports & characterization tests
│   ├── middleware.rs               # Auth middleware (WADM HS256 + Korgan EdDSA bridge + traversal guard)
│   ├── korgan/                     # WADM <-> Korgan integration layer
│   │   ├── bridge.rs               # Actix-Web <-> Axum in-process bridge + /metrics loopback guard
│   │   ├── cors.rs                 # Hardened CORS (explicit origins or loopback/LAN/same-host fallback)
│   │   ├── admin_api.rs            # /api/korgan/* admin endpoints
│   │   ├── cli.rs                  # `wadm korgan` CLI subcommands
│   │   ├── config.rs               # Dual-backend config (SQLite+Memory default, Postgres+Redis optional)
│   │   └── lifecycle.rs            # EventWorker, RetentionGcWorker, graceful shutdown drain
│   ├── api/                        # WADM REST & WebSocket controllers
│   ├── apps/                       # App Store templates & manifest definitions (manifest.rs)
│   ├── auth/                       # UserDatabase (SQLite), Argon2id, RBAC, extract_client_ip, startup purge
│   ├── audit/                      # SQLite WAL audit logger
│   ├── characterization_tests.rs   # Characterization tests for core WADM behaviors
│   ├── cluster/                    # Reverse WebSocket cluster hub & agent tunnel
│   ├── dns/                        # Provider-independent DNS core: planner, wizards, stored plans, Cloudflare provider, verification
│   ├── drivers/                    # OS trait abstractions (APT/DNF/Pacman, systemd, UFW, memory, network)
│   ├── jobs/                       # Asynchronous JobManager, JobDatabase, and SSE log broadcasting
│   ├── plugins/                    # Out-of-process UDS JSON-RPC 2.0 plugin host & store
│   ├── proxy/                      # Embedded asset server + reverse proxy
│   ├── sites/                      # Per-site Nginx + PHP-FPM runtime orchestration, config validation & catalog
│   └── ssl/                        # Rustls TLS, self-signed rcgen, Let's Encrypt instant-acme
├── tests/
│   ├── korgan_admin_api.rs         # /api/korgan/* integration tests
│   ├── korgan_bridge.rs            # 42-route bridge, cookies, EdDSA, RFC 9457 integration tests
│   ├── korgan_cli.rs               # CLI lifecycle & concurrency integration tests
│   ├── security_hardening.rs       # C1–C5, B2, B3, B11 HTTP security integration tests
│   └── e2e_korgan/                 # 4-tier opaque-box E2E suite (245 tests)
└── web/                            # React 19 / TypeScript / Vite 7 SPA
```

---

## 3. Dual-Backend Storage & Lifecycle

- **Default (Zero-External-Dependency Mode):**
  - WADM operational state: `$WADM_DATA_DIR/wadm.db` (SQLite WAL with `busy_timeout = 5000`).
  - Korgan IAM state: `$WADM_DATA_DIR/korgan.db` (separate SQLite WAL with `busy_timeout = 5000` to prevent writer lock contention) + in-process concurrency-safe memory token/rate-limiter stores.
  - Auto-persisted Ed25519 signing key (`.korgan_ed25519.pem`) and AES-256 master key (`.korgan_aes_master_key`) in `$WADM_DATA_DIR` (mode `0o600`).
- **External Scale Mode:**
  - Enabled when both `DATABASE_URL` (`postgres://`) and `REDIS_URL` (`redis://`) are provided (partial config fails closed).
- **Background Workers:**
  - `EventWorker` and `RetentionGcWorker` run inside WADM's Tokio runtime and drain shielded tasks before stopping via `CancellationToken`.

---

## 4. Security Architecture & Hardening Invariants

### 4.1. Authentication & Client IP
- **WADM Auth:** Argon2id password hashing, TOTP (RFC 6238), HS256 JWTs signed with 256-bit `OsRng` secret (`.wadm_jwt_secret`, `0o600`), token revocation table.
- **Korgan IAM Bridge:** `src/middleware.rs` bypasses `/api/v1/*`, `/health*`, `/metrics`, `/.well-known/jwks.json`, `/openapi.json`, `/api-docs/openapi.json`, `/docs*` (with strict percent-decoded path traversal rejection) and verifies Korgan EdDSA JWTs (`Authorization: Bearer` or `__Host-access_token` cookie) against session blacklist + active user status.
- **Cookie Security:** `WADM_SECURE_COOKIE` defaults to the request scheme (HTTPS -> `Secure`, plain HTTP -> non-`Secure` so LAN HTTP logins work) unless explicitly overridden.
- **Client IP & Rate Limiting:** `extract_client_ip` uses TCP `peer_addr()` by default; `X-Forwarded-For` (rightmost untrusted entry) is only honored when `WADM_TRUST_PROXY=1`, preventing rate-limit bypass and audit IP spoofing (C2).
- **No Hardcoded Accounts:** Legacy default `korgan` / `KorganPassword123!` creation is removed; `UserDatabase::new` automatically purges any pre-existing `korgan` account whose password still matches the known default while preserving accounts with rotated passwords (C3).

### 4.2. Role-Based Access Control (RBAC) Matrix
| Role | Permitted Surface | Explicitly Denied (`403 Forbidden`) |
|---|---|---|
| `Viewer` | Read-only system telemetry (`/api/stats`, `/api/system`, `/api/docker`, `/api/packages`, `/api/services`, `/api/cluster/nodes` list) | Filesystem (`/api/files/*`), server/audit/service logs (`/api/logs`, `/api/audit-logs`, `/api/services/*/logs`), OS users/groups/cron/hosts (`/api/system/{users,groups,cron,hosts}`), DB tables/data/backups/queries (`/api/db/*`), all mutations |
| `Operator` | `Viewer` + service/container/site/maintenance operations, filesystem access (excluding the credential/secret denylist; confined to `WADM_FILE_ROOTS` when set), logs & audit read, DB read/backup-create operations. **Root-equivalent in practice** (see ADR-0005) | Admin-only actions: user management (`/api/users/*`), terminal PTY (`/api/terminal/ws`), `/api/korgan/*`, package mutations, firewall mutations, app uninstall/credentials, config updates, DB query/restore/delete, proxy route mutations, cluster join-token/delete/job/command execution, SSL/TLS mutation, log clearing, plugin install/uninstall |
| `Admin` | Full supervisory control; exempt from `WADM_FILE_ROOTS` | Secret files in `/api/files/*` (`.wadm_jwt_secret`, `.korgan*`, `korgan.db*`, `/etc/shadow`, SSH private and host keys, Let's Encrypt/WireGuard keys, `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.gnupg`, shell/DB history, ...) always return `400 Bad Request`, for every role |

Public self-registration (`POST /api/v1/auth/register`) is **closed by default**; set `WADM_ALLOW_REGISTRATION=1` to open it (ADR-0006). OAuth sign-up is governed separately by enabling a provider.

### 4.3. Network, CORS, CSP & Observability Guardrails
- **CORS (`src/korgan/cors.rs`):** When `WADM_ALLOWED_ORIGINS` / `KORGAN__SERVER__CORS_ALLOWED_ORIGINS` are unset, the fallback allows credentials only for loopback (`localhost`, `127.0.0.1`, `[::1]`), private/LAN IPs (`RFC1918`, link-local, IPv6 ULA/link-local), `.local`/`.lan`/`.home.arpa`, or origins matching the request `Host` header on ports `8168`/`5173`. Public third-party origins on those ports are rejected (C5).
- **Panel-Only CSP (`src/main.rs`):** Content-Security-Policy is injected on WADM panel HTML responses without interfering with reverse-proxied App Store applications.
- **`/metrics` Loopback Guard (`src/korgan/bridge.rs`):** Non-loopback peers receive `403 Forbidden` on `/metrics` unless explicitly permitted.
- **Logging (`src/api/logs.rs`):** Honours `RUST_LOG` with `sqlx=warn` default to prevent SQL query log flooding.

---

## 5. Verification Gates

All changes must pass before local commit:
1. `SQLX_OFFLINE=true cargo clippy --workspace --all-targets -- -D warnings`
2. `SQLX_OFFLINE=true cargo test --workspace --all-targets` (includes `korgan` unit/integration tests, `wadm` lib + `characterization_tests`, `korgan_admin_api`, `korgan_bridge`, `korgan_cli`, `security_hardening`)
3. `cd web && npm run lint && npm run build`
4. Full 4-tier E2E suite (`tests/e2e_korgan/run_e2e.sh`, 245 tests) on architectural/bridge/UI changes
