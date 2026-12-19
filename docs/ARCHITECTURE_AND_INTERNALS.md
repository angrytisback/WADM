# WADM Architecture and Internals

**Version:** WADM v0.99.0 + embedded Korgan IAM v0.26.1
**Audience:** Principal Engineers, maintainers, and security reviewers
**Status:** Authoritative for the v0.99.0 release line

---

## 1. Workspace Topology

WADM compiles into a single native Linux binary (`wadm`) built from a two-crate Cargo workspace plus an embedded React 19 SPA:

```text
wadm/
├── Cargo.toml                      # Workspace manifest (members = [".", "crates/korgan"], exclude = ["fuzz"])
├── Cargo.lock
├── src/                            # WADM crate — Rust 2021, Actix-Web 4
│   ├── main.rs                     # Entry point, CLI dispatch, dual-stack HTTP/Rustls server, CSP headers
│   ├── lib.rs                      # Library crate exports & characterization tests
│   ├── middleware.rs               # Dual-JWT auth middleware (WADM HS256 + Korgan EdDSA) & traversal guard
│   ├── api/                        # Actix-Web REST & WebSocket controllers (apps, auth, cluster, db, dns, files, firewall, jobs, logs, monitor, pkgmgr, plugins, services, sites, ssl, system/, terminal, ui)
│   ├── apps/                       # App Store templates & manifest definitions (manifest.rs)
│   ├── audit/                      # SQLite WAL audit logger
│   ├── auth/                       # UserDatabase (SQLite), Argon2id, RBAC, extract_client_ip, startup purge
│   ├── cluster/                    # Reverse WebSocket cluster hub & headless node agent
│   ├── dns/                        # Provider-independent DNS core (planner, wizards, stored plans, Cloudflare, DoH)
│   ├── drivers/                    # OS trait adapters (APT/DNF/Pacman, systemd, UFW, MySQL/Postgres)
│   ├── jobs/                       # Asynchronous JobManager, JobDatabase, and SSE log broadcasting
│   ├── korgan/                     # In-process Korgan integration (bridge, config, cors, admin_api, cli, lifecycle)
│   ├── plugins/                    # Out-of-process UDS JSON-RPC 2.0 plugin supervisor & installer
│   ├── proxy/                      # Embedded rust-embed asset server (mod.rs) & HTTP/WS reverse proxy (service.rs)
│   ├── sites/                      # Per-site Nginx + PHP-FPM runtime orchestration (catalog, db, templates, config, container_driver)
│   └── ssl/                        # Rustls TLS, self-signed rcgen, Let's Encrypt instant-acme & renewal
├── crates/
│   └── korgan/                     # Korgan IAM — Rust 2024, Axum 0.8 (adapters -> application -> ports -> domain)
│       ├── Cargo.toml
│       ├── migrations/             # PostgreSQL migrations
│       ├── migrations_sqlite/      # Embedded SQLite migrations
│       └── src/                    # Domain, ports, application, bootstrap, config, security, telemetry, adapters
├── web/                            # React 19 + TypeScript + Vite 7 SPA
│   ├── package.json
│   ├── vite.config.ts
│   └── dist/                       # Built static assets embedded via rust-embed in src/proxy/mod.rs
├── benches/                        # Hot-path micro-benchmarks (hot_paths.rs)
├── fuzz/                           # libFuzzer parser targets (fuzz_targets/fuzz_parsers.rs)
├── docs/                           # Architecture, ADR, API, user guide, and glossary docs
└── tests/                          # Rust integration tests (korgan_*.rs, security_hardening.rs) & E2E suite (tests/e2e_korgan/)
```

### Crate Matrix

| Crate | Edition | HTTP Stack | Role |
|---|---|---|---|
| `wadm` (root) | Rust 2021 | Actix-Web 4 | Host control plane, reverse proxy, job runner, embedded SPA shell |
| `korgan` (`crates/korgan`) | Rust 2024 | Axum 0.8 | Identity, sessions, tokens, MFA/Passkeys/OAuth2, KVKK/GDPR, audit ledger |

The React SPA (`web/src/`) is built via Vite to `web/dist/` and embedded into the `wadm` binary at compile time via `rust-embed` (`src/proxy/mod.rs`).

---

## 2. Request Routing and the In-Process Bridge

WADM owns the listening socket (`WADM_PORT`, default `8168`). Korgan does not bind a separate HTTP port; instead `src/korgan/bridge.rs` translates Actix `HttpRequest` values into `http::Request` and dispatches in-process via `tower::ServiceExt::oneshot` against the Axum `Router` returned by `crates/korgan/src/adapters/inbound/http/router.rs`.

```mermaid
flowchart TD
    Client["Client Browser / CLI"] --> Listener["Actix HttpServer (src/main.rs)"]
    Listener --> AuthMW["Auth Middleware (src/middleware.rs)"]
    AuthMW --> Router{"Route Match"}
    Router -->|"/api/v1/*, /health*, /.well-known/*, /metrics, /docs*"| Bridge["Korgan Bridge (src/korgan/bridge.rs)"]
    Router -->|"/api/*"| ApiHandlers["WADM API Controllers (src/api/)"]
    Router -->|"/apps/* or Subdomain"| ProxySvc["Reverse Proxy (src/proxy/service.rs)"]
    Router -->|"Static / SPA Fallback"| Assets["Embedded Assets (src/proxy/mod.rs)"]
    Bridge -->|"tower::oneshot"| KorganRouter["Axum Router (crates/korgan)"]
    KorganRouter --> KorganApp["Korgan Application & Ports"]
    KorganApp --> KorganAdapters["SQLite/PG + Memory/Redis Adapters"]
    ProxySvc -->|"127.0.0.1:<port>"| Upstream["Deployed App Container"]
    ApiHandlers --> Jobs["JobManager (src/jobs/mod.rs)"]
```

Routes for Korgan (`/api/v1/*`, `/health`, `/health/live`, `/health/ready`, `/metrics`, `/.well-known/jwks.json`, `/openapi.json`, `/api-docs/openapi.json`, `/docs`) are mounted before `.default_service(...)` so they never fall through to the React SPA fallback or reverse proxy.

---

## 3. Module Dependency Layering

```mermaid
flowchart TD
    subgraph WADM["WADM Crate (src/)"]
        Api["api (src/api/)"]
        Jobs["jobs (src/jobs/)"]
        Plugins["plugins (src/plugins/)"]
        Ssl["ssl (src/ssl/)"]
        Drivers["drivers (src/drivers/)"]
        Proxy["proxy (src/proxy/)"]
        Auth["auth & audit"]
    end
    subgraph Korgan["Korgan Crate (crates/korgan/src/)"]
        KAdapters["adapters"]
        KApp["application"]
        KPorts["ports"]
        KDomain["domain"]
    end
    Api --> Jobs
    Api --> Proxy
    Api --> Auth
    Jobs --> Plugins
    Jobs --> Ssl
    Jobs --> Drivers
    Plugins --> Jobs
    Ssl --> Jobs
    KAdapters --> KApp
    KApp --> KPorts
    KPorts --> KDomain
    Api -.->|"in-process bridge"| KAdapters
```

- `src/jobs/mod.rs` houses `JobDatabase`, `JobManager`, `JobTaskPayload`, and `JobLogEvent`, eliminating upward `src/ssl/renewal.rs -> src/api/jobs.rs` and `src/plugins/installer.rs -> src/api/jobs.rs` inversions (see [ADR-0004](adr/0004-modular-api-layer-boundaries.md)).
- `src/dns/` is a provider-independent core (`DnsProvider` trait, pure planner, wizards, stored plans, DoH verification) with `cloudflare.rs` as its only provider; `src/ssl/dns01.rs` and `src/api/dns.rs` consume it, and apply/revert run as `JobManager` jobs (see [ADR-0008](adr/0008-dns-core-and-provider-credentials.md)).
- `src/sites/` manages per-site web hosting behind a `SiteRuntimeDriver` trait (`container_driver.rs` provisions Alpine `nginx` + `php-fpm` `pm=ondemand` stacks on localhost ports and registers domain routes in `ProxyDatabase`); config edits validate `php.ini` / `nginx.conf` limits and roll back automatically if `nginx -t` fails (see [ADR-0009](adr/0009-per-site-runtimes-and-customizable-ui.md)).
- `src/api/system/` decomposes system management into focused submodules (`cron.rs`, `hosts.rs`, `info.rs`, `power.rs`, `users.rs`, `mod.rs`) with blocking subprocess calls offloaded onto `tokio::task::spawn_blocking`.

---

## 4. Dual-Backend Storage and Lifecycle

### Storage Backends

| Store | Owner | Default Path | Engine | Mode |
|---|---|---|---|---|
| `wadm.db` | WADM | `$WADM_DATA_DIR/wadm.db` | SQLite (`rusqlite`) | WAL, `synchronous = NORMAL` |
| `korgan.db` | Korgan | `$WADM_DATA_DIR/korgan.db` | SQLite (`sqlx`) | WAL, `busy_timeout = 5000` |

- **Default Mode (Zero External Dependencies):** Uses `wadm.db`, `korgan.db`, and in-process memory token/rate-limiter adapters (`crates/korgan/src/adapters/outbound/memory/`).
- **External Scale Mode (`src/korgan/config.rs`):** Activated when **both** `DATABASE_URL` (`postgres://`) and `REDIS_URL` (`redis://`) (or `KORGAN__DATABASE__URL` / `KORGAN__REDIS__URL`) are set. Partial configuration (setting only one of the pair) fails closed at startup without silently falling back to SQLite (see [ADR-0002](adr/0002-dual-backend-sqlite-postgres-storage.md)).

### Persisted Keys & Secrets

Keys are generated automatically on first startup under `$WADM_DATA_DIR` with `0o600` permissions on Unix:
- `.wadm_jwt_secret` — 256-bit `OsRng` HS256 signing key (`src/api/auth.rs`).
- `.korgan_ed25519.pem` — Ed25519 signing key for Korgan JWTs (`crates/korgan/src/bootstrap.rs`).
- `.korgan_aes_master_key` — AES-256 master key for Korgan encrypted secrets (`crates/korgan/src/bootstrap.rs`).
- `.wadm_dns_key` — AES-256-GCM key that encrypts the stored DNS provider token (`src/dns/credentials.rs`); on the file-API denylist.
- `.wadm_setup_token` — One-time first-run setup token removed upon setup completion (`src/api/auth.rs`).

### Background Workers

- `JobManager` (`src/jobs/mod.rs`): Single-consumer Tokio task processing package updates, DB backups, App Store installs, site lifecycle/runtime switches (`SiteOp`), ACME issuance (HTTP-01 or DNS-01), DNS plan apply/revert, and plugin installs/uninstalls, streaming output over `tokio::sync::broadcast` + SSE.
- `EventWorker` & `RetentionGcWorker` (`src/korgan/lifecycle.rs`): Run inside WADM's Tokio runtime and drain cleanly on `CancellationToken` shutdown.
- Telemetry loop (`src/api/monitor.rs`), certificate renewal daemon (`src/ssl/renewal.rs`), and cluster heartbeat auditor (`src/cluster/hub.rs`).

---

## 5. Security Architecture

### 5.1 Dual-JWT Auth Middleware (`src/middleware.rs`)
- Public and Korgan-owned paths (`/api/v1/*`, `/health*`, `/metrics`, `/.well-known/jwks.json`, `/openapi.json`, `/api-docs/openapi.json`, `/docs*`) bypass WADM's `Auth` middleware after strict percent-decoded path-traversal rejection (`..`, `\`, control chars).
- Protected `/api/*` endpoints verify either a WADM HS256 JWT (checked against the SQLite revocation list) or a Korgan EdDSA JWT (verified against Korgan's active JWKS keys, session blacklist, and user active status, mapping `Superadmin` to `Admin` and standard Korgan `User` to `Viewer`).

### 5.2 `WADM_TRUST_PROXY` and Client IP Resolution (`src/auth/models.rs`)
- `extract_client_ip` defaults to TCP `peer_addr()`.
- `X-Forwarded-For` is consulted **only** when `WADM_TRUST_PROXY` is truthy (`1`, `true`, `yes`), selecting the **rightmost** non-empty entry (`client_ip_from_forwarded`) so clients cannot spoof left-most entries to bypass the `(username, IP)` login rate limiter or forge audit-log IPs.

### 5.3 Filesystem Path Normalization & Denylist (`src/api/files.rs`)
- `validate_and_sanitize_path` rejects empty inputs, null bytes, and `..` components, canonicalizes existing paths (or parent directories for new files), and normalizes components (`normalize_components`) before applying read/write denylists so redundant separators (`//etc/x`, `/./etc/x`) cannot bypass prefix checks.
- Sensitive WADM/Korgan secrets (`.wadm_jwt_secret`, `.korgan*`, `korgan.db*`, `/etc/shadow`, SSH keys) are always rejected, shell startup files (`.bashrc`, `.profile`, `.zshrc`, etc.) are write-protected, and recursive deletes refuse paths equal to or containing the data directory or protected files.

### 5.4 Web Terminal PTY Hardening (`src/api/terminal.rs`)
- Enforces `Admin` role plus explicit `developer_mode` setting in `wadm-config.json`.
- Uses a bounded channel (`mpsc::channel(256)` with `blocking_send`) between the PTY reader thread and WebSocket writer to prevent slow-client memory exhaustion.
- Validates `RESIZE:<cols>x<rows>` frames (`cols` in `1..=500`, `rows` in `1..=200`) and scrubs sensitive backend env vars (`WADM_SETUP_TOKEN`, `DATABASE_URL`, `REDIS_URL`, `KORGAN__SECURITY__*`, `KORGAN__MAIL__*`, `KORGAN__OAUTH__*`) before spawning the shell.

### 5.5 Reverse Proxy Header & Scheme Hygiene (`src/proxy/service.rs`)
- Strips RFC 9110 §7.6.1 hop-by-hop headers plus any dynamic header names listed in `Connection` on both inbound requests and upstream responses.
- Strips client-supplied spoofable proxy headers (`x-forwarded-for`, `x-real-ip`, `x-forwarded-proto`, `x-forwarded-host`, `x-forwarded-prefix`, `forwarded`) before attaching WADM-authored proxy headers.
- Validates WebSocket upstream targets via `http_base_to_ws` (`http://` → `ws://`, `https://` → `wss://`) and rejects non-HTTP(S) schemes.
