# WADM & Korgan IAM API Reference

**Version:** WADM v0.99.0 · Korgan IAM v0.26.1
**Source of truth:** `src/middleware.rs`, `src/api/mod.rs`, `src/korgan/admin_api.rs`, `src/korgan/bridge.rs`, `crates/korgan/src/adapters/inbound/http/router.rs`, `crates/korgan/src/adapters/inbound/http/extractors/auth.rs`

---

## 1. Authentication & RBAC Model

### 1.1 Roles

WADM enforces a three-tier role hierarchy (`Viewer < Operator < Admin` in `src/auth/models.rs`), where higher roles inherit all capabilities of lower roles:

| Role | Capability |
|------|-----------|
| `Viewer` | Read-only access to panel status/telemetry (`GET /api/stats`, `/api/stats/stream`, `/api/system`, `/api/system/dependencies`, `/api/system/power/status`, `/api/system/dns`, `/api/system/disks`), package listings, service list, Docker list/status/stats, firewall status, App Store catalog/status, WADM config read, site runtime catalog and site listings (`docroot` omitted), plugin list/details/store catalog, SSL config, cluster node listings/read-only node stats/system/services, `GET /api/auth/me`, and personal UI preferences (`GET/PUT/DELETE /api/ui/preferences`). |
| `Operator` | `Viewer` capabilities plus process inspection/kill (`/api/processes`, `/api/processes/kill`), speedtest (`/api/system/speedtest`), read-only listings of OS users/groups/cron/hosts, service control & logs (`/api/services/{name}`, `/api/services/{name}/logs`), Docker service start and container `start`/`stop`/`restart` (NOT `remove`), database listing/table listing/backup creation, app installation (`/api/apps/install`), file listing/read/write/create/upload/download (restricted to `WADM_FILE_ROOTS` and non-denylisted paths), site creation/lifecycle/runtime/config/logs/deletion, WADM logs & audit logs read (`/api/logs`, `/api/audit-logs`), job listing/status/streaming (`/api/jobs*`), plugin enable/disable/rpc/ping, reverse-proxy route listing, and cluster node service control / job listing. |
| `Admin` | `Operator` capabilities plus system maintenance & power actions (`reboot`, `power`, `maintenance`, `dns/flush`, `dependencies/install`), OS user/group/cron/hosts mutations, all package mutations (`/api/packages/{upgrade,install,update-all,remove,remove-dry-run}`), Docker container `remove`, firewall mutations (`/api/firewall/{action,install,rules}`), database query/table-data/backup-list/restore/upload/download/delete, app credentials/uninstall/mailserver stack update, file deletion (`/api/files/delete`), WADM config updates (`POST /api/config`), interactive terminal WebSocket (`/api/terminal/ws`, also requires `developer_mode: true`), clearing WADM logs (`POST /api/logs/clear`), plugin store refresh/install/update/uninstall, WADM user management (`/api/users*`), all DNS endpoints (`/api/dns/*`), SSL certificate & toggle endpoints (`/api/ssl/*`), reverse-proxy route mutations (`POST/DELETE /api/proxy/routes*`), cluster token generation / node deletion / remote job execution / remote command execution, and all `/api/korgan/*` admin endpoints. |

### 1.2 WADM HS256 JWT

WADM issues HS256 (symmetric HMAC-SHA256) JWTs signed with `.wadm_jwt_secret` (inside `WADM_DATA_DIR`). Claims include `sub` (username), `role` (`viewer` | `operator` | `admin`), `iat`, `exp` (2-hour TTL), and `jti`.

WADM HS256 tokens are presented via:

- `wadm_token` cookie (HTTP-only, `SameSite=Strict`, `Path=/`, `Max-Age=86400`, `Secure` when HTTPS or `WADM_SECURE_COOKIE=1|true`),
- `Authorization: Bearer <token>` header, or
- WebSocket/SSE fallback (`Sec-WebSocket-Protocol` header, or `?token=` query parameter) on `/api/terminal/ws`, `/api/stats/stream`, and `/api/jobs/{id}/stream`.

### 1.3 Korgan EdDSA JWT & WADM Control Plane Bridging

The embedded Korgan IAM issues EdDSA (Ed25519) access JWTs (public keys published at `/.well-known/jwks.json`). Claims include `sub` (user UUID), `sid` (session ID), `exp`, `iat`, `iss`, `aud`, `jti`, `auth_time`, and `amr`. Korgan sets the `__Host-access_token` (and `__Host-refresh_token`) cookies on cookie-mode logins and returns bearer tokens for header/API clients.

**WADM Control Plane (`/api/*` and `/api/korgan/*`):** `src/middleware.rs` accepts **both** WADM HS256 JWTs and bridged Korgan EdDSA JWTs:

1. Credentials are checked in precedence order:
   1. `wadm_token` cookie (HS256 only),
   2. `Authorization: Bearer <token>` header (HS256 first, falling back to Korgan EdDSA verification),
   3. `Sec-WebSocket-Protocol` or `?token=` fallback on `/api/terminal/ws`, `/api/stats/stream`, and `/api/jobs/{id}/stream` (HS256 first, falling back to Korgan EdDSA),
   4. `__Host-access_token` cookie (Korgan EdDSA only).
2. Thus, on WADM `/api/*` and `/api/korgan/*`, the `wadm_token` cookie takes precedence over `Authorization: Bearer` and `__Host-access_token`, and `Authorization: Bearer` takes precedence over `__Host-access_token`.
3. Bridged Korgan EdDSA tokens are verified against Korgan's Ed25519 key, `iss`/`aud`/`exp`, session revocation blacklist, active session record, and `Active` user account status, then mapped to WADM roles:
   - Korgan `User` → WADM `Viewer`
   - Korgan `Admin` | `Superadmin` → WADM `Admin`

### 1.4 Hybrid Rejection Rule (`krg_sec_01`) on Korgan `/api/v1/*`

The **Hybrid Rejection Rule** (`crates/korgan/src/adapters/inbound/http/extractors/auth.rs`) applies on **Korgan's `/api/v1/*` routes**:

- If a request to `/api/v1/*` carries **both** an `Authorization: Bearer` header **and** a `__Host-access_token` cookie, it is **rejected outright with HTTP `401`** (`Unauthenticated`) regardless of whether either or both tokens are valid. This prevents confused-deputy / channel-shadowing attacks across bearer and cookie channels.
- Korgan also enforces `token_delivery_mode` (`dual`, `cookie_only`, `header_only`): `cookie_only` rejects `Authorization: Bearer`, and `header_only` rejects `__Host-access_token`.
- Protected `/api/v1/*` routes accept only Korgan EdDSA JWTs (HS256 WADM tokens are not accepted on `/api/v1/*`).

### 1.5 Unauthenticated / Auth-Bypass Routes

`src/middleware.rs::should_bypass_auth` (after rejecting malformed or path-traversal URLs) bypasses WADM JWT middleware for these exact paths:

- **WADM Control Plane:**
  - `GET /api/auth/status`
  - `POST /api/auth/login`
  - `POST /api/auth/setup/init` (requires `X-Setup-Token` header)
  - `POST /api/auth/setup/confirm` (requires `X-Setup-Token` header)
  - `POST /api/auth/logout`
  - `GET /api/health`
  - `GET /api/cluster/tunnel` (WebSocket upgrade; authenticates via cluster node or join token)
  - `GET /.well-known/acme-challenge/{token}` (mounted outside `/api` in `src/main.rs` for ACME HTTP-01)
- **Bridged Korgan Routes (forwarded to Korgan's Axum router):**
  - `/api/v1` and `/api/v1/*` (individual `/api/v1/*` endpoints enforce their own Korgan `AuthUser` / `StepUpUser` / `AdminUser` / `PendingDeletionAuthUser` extractors where required — see §4)
  - `/health`, `/health/live`, `/health/ready`
  - `/metrics` — **loopback-only (`127.0.0.1` / `::1`) by default** (`403 Forbidden` for remote peers unless `WADM_METRICS_PUBLIC=1` or `true`; omitted if Korgan is configured with a dedicated `metrics_addr`)
  - `/.well-known/jwks.json`
  - `/openapi.json`, `/api-docs/openapi.json`
  - `/docs` and `/docs/*`

---

## 2. WADM Control Plane (`/api/*`)

Base path: `/api` (except `/api/health`, which is also mounted at `/api/health`). All routes require a valid WADM HS256 JWT or bridged Korgan EdDSA JWT unless marked `none`. Role requirements are enforced per handler.

### 2.1 Auth (`/api/auth/*`) & Health

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/health` | none | Health probe returning `{"status": "ok"}`. |
| GET | `/api/auth/status` | none | Returns `{"setup_required": bool, "has_session": bool}`. |
| POST | `/api/auth/setup/init` | none | Begin first-time admin setup. Requires `X-Setup-Token` header. Returns `{secret, qr}` for TOTP enrollment. |
| POST | `/api/auth/setup/confirm` | none | Complete first-time admin setup with `{password, code, secret}` and `X-Setup-Token` header. Sets `wadm_token` cookie and returns `{token, username, role}`. |
| POST | `/api/auth/login` | none | Authenticate with `{username?, password, code?}` (`admin` defaults when omitted and requires TOTP `code`). Sets `wadm_token` cookie and returns `{token, username, role}`. |
| POST | `/api/auth/logout` | none | Revokes the presented HS256 token (if any) and clears `wadm_token`. |
| GET | `/api/auth/me` | Viewer | Return `{username, role}` for the authenticated principal. |

### 2.2 Telemetry & Processes

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/stats` | Viewer | Snapshot of system telemetry (CPU, memory, disk, network, load, GPUs). |
| GET | `/api/stats/stream` | Viewer | Server-Sent Events stream of telemetry snapshots (`data:` JSON frames). Supports `Sec-WebSocket-Protocol` / `?token=` fallback. |
| GET | `/api/processes` | Operator | List top 50 processes sorted by CPU usage. |
| POST | `/api/processes/kill` | Operator | Send signal to a process (`{pid, signal}`). PID `<= 1` is forbidden. |

### 2.3 System & Maintenance (`/api/system/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/system` | Viewer | Detailed host information (OS, kernel, uptime, CPU/memory/swap, sudo status, SMART disks, thermal/GPU stats). |
| GET | `/api/system/dependencies` | Viewer | List declared system dependencies and installation status. |
| POST | `/api/system/dependencies/install` | Admin | Install a declared system dependency (`{name}`). |
| POST | `/api/system/reboot` | Admin | Initiate an immediate host reboot. |
| POST | `/api/system/power` | Admin | Schedule or execute a power action (`reboot`, `shutdown`, `cancel`, etc.). |
| GET | `/api/system/power/status` | Viewer | Return scheduled systemd shutdown/reboot status. |
| POST | `/api/system/maintenance` | Admin | Run host maintenance action (`memory_flush`, `cache_clean`, `swap_flush`, `trim`, `full_clean`). |
| GET | `/api/system/dns` | Viewer | Return host DNS resolver statistics or `/etc/resolv.conf` summary. |
| POST | `/api/system/dns/flush` | Admin | Flush system DNS resolver caches. |
| POST | `/api/system/speedtest` | Operator | Run `speedtest-cli` / `speedtest` and return bandwidth/latency results. |
| GET | `/api/system/users` | Operator | List OS-level users from `/etc/passwd`. |
| POST | `/api/system/users` | Admin | Create an OS-level user. |
| PUT | `/api/system/users/{username}` | Admin | Update an OS-level user. |
| DELETE | `/api/system/users/{username}` | Admin | Delete an OS-level user. |
| GET | `/api/system/groups` | Operator | List OS-level groups from `/etc/group`. |
| POST | `/api/system/groups` | Admin | Create an OS-level group. |
| DELETE | `/api/system/groups/{name}` | Admin | Delete an OS-level group. |
| GET | `/api/system/cron` | Operator | List current user's crontab entries. |
| POST | `/api/system/cron` | Admin | Add a cron entry (`{schedule, command}`). |
| DELETE | `/api/system/cron` | Admin | Delete a cron entry (`{id}` in JSON body, e.g. `"user-0"`). |
| GET | `/api/system/hosts` | Operator | Return `/etc/hosts` raw content and parsed entries. |
| POST | `/api/system/hosts` | Admin | Replace `/etc/hosts` (`{content}`). |
| GET | `/api/system/disks` | Viewer | List mounted disk partitions and storage usage. |

### 2.4 Packages (`/api/packages/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/packages` | Viewer | List upgradable packages. |
| GET | `/api/packages/installed` | Viewer | List installed packages. |
| POST | `/api/packages/upgrade` | Admin | Upgrade a single package (`{name}`). |
| POST | `/api/packages/install` | Admin | Queue a background job to refresh index and install a package (`{name}`). Returns `202` `{job_id, status, message}`. |
| POST | `/api/packages/update-all` | Admin | Queue a background job to update all packages. |
| POST | `/api/packages/remove` | Admin | Remove an installed package (`{name}`). |
| POST | `/api/packages/remove-dry-run` | Admin | Preview dependencies/impact of removing a package (`{name}`). |

### 2.5 Services (`/api/services/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/services` | Viewer | List systemd (or OpenRC) services and their status. |
| POST | `/api/services/{name}` | Operator | Control a service (`{action: "start"\|"stop"\|"restart"\|"enable"\|"disable"}`). |
| GET | `/api/services/{name}/logs` | Operator | Tail the last 100 `journalctl` log lines for a service. |

### 2.6 Firewall (`/api/firewall/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/firewall` | Viewer | Return firewall status and active rules. |
| POST | `/api/firewall/action` | Admin | Enable or disable the firewall (`{action: "enable"\|"disable"}`). |
| POST | `/api/firewall/install` | Admin | Install `ufw` via the host package manager. |
| POST | `/api/firewall/rules` | Admin | Add a UFW rule (`{rule}`). |
| DELETE | `/api/firewall/rules` | Admin | Delete a UFW rule (`{rule}` in JSON body). |

### 2.7 Docker (`/api/docker/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/docker` | Viewer | List Docker containers (`all: true`). |
| GET | `/api/docker/status` | Viewer | Return Docker installation, daemon reachability, and version (`{installed, running, version}`). |
| POST | `/api/docker/start` | Operator | Start the `docker` systemd service. |
| POST | `/api/docker/{id}` | Operator / Admin | Container lifecycle action (`{action}`). **`start`**, **`stop`**, and **`restart`** require **Operator**; **`remove`** requires **Admin**. |
| GET | `/api/docker/{id}/stats` | Viewer | Return one-shot CPU and memory stats for a container. |

### 2.8 Databases (`/api/db/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/db` | Operator | List detected native and containerized databases. |
| GET | `/api/db/{engine}/{db_name}/tables` | Operator | List tables in a database (optional `?container_id=`). |
| GET | `/api/db/{engine}/{db_name}/{table_name}/data` | Admin | Return up to 100 rows from a table (`SELECT * FROM <table> LIMIT 100`). |
| POST | `/api/db/{engine}/{db_name}/query` | Admin | Execute a SQL query (`{query}`, optional `?container_id=`). |
| GET | `/api/db/{engine}/{db_name}/backups` | Admin | List stored backup files for a database. |
| POST | `/api/db/{engine}/{db_name}/backup` | Operator | Queue a background backup job (`202` `{job_id, status, message}`). |
| POST | `/api/db/{engine}/{db_name}/upload` | Admin | Multipart upload of an external `.sql` backup file. |
| POST | `/api/db/{engine}/{db_name}/backups/{filename}` | Admin | Restore a database from a stored backup file. |
| DELETE | `/api/db/{engine}/{db_name}/backups/{filename}` | Admin | Delete a stored backup file. |
| GET | `/api/db/{engine}/{db_name}/backups/{filename}/download` | Admin | Download a stored backup file. |

### 2.9 App Store (`/api/apps/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/apps` | Viewer | List available App Store templates. |
| GET | `/api/apps/status` | Viewer | List install state and proxy access info for all catalog apps (no secrets). |
| POST | `/api/apps/install` | Operator | Install an app template (`{id, access_mode?, domain?, allow_exposed_ports?, approved_ports?}`). |
| POST | `/api/apps/mailserver/update-stack` | Admin | Rewrite an existing Mailserver stack to the pinned image/config volume and re-run `docker compose up`. |
| GET | `/api/apps/{id}/credentials` | Admin | Return generated `credentials.txt` contents and proxy info for an installed app. |
| POST | `/api/apps/{id}/uninstall` | Admin | Tear down containers, remove files, and purge proxy route (`?force=true` removes files even if teardown fails). |

### 2.10 Files (`/api/files/*`)

Every file endpoint requires at least **Operator** (`Viewer` receives `403`). A path that hits the denylist (credential stores, host keys, WADM's own secrets) or, for Operators, lies outside `WADM_FILE_ROOTS` is rejected with `400` for reads and writes alike.

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/files/list?path=` | Operator | List directory contents. |
| GET | `/api/files/read?path=` | Operator | Read a file's contents. |
| POST | `/api/files/write` | Operator | Write a file (`{path, content}`). |
| POST | `/api/files/create` | Operator | Create a file or directory (`{path, is_dir}`). |
| DELETE | `/api/files/delete?path=` | Admin | Delete a file or directory (blocks protected subtrees). |
| GET | `/api/files/download?path=` | Operator | Download a file. |
| POST | `/api/files/upload` | Operator | Multipart upload. |

### 2.11 Config (`/api/config`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/config` | Viewer | Return `AppConfig` (`{developer_mode}`). |
| POST | `/api/config` | Admin | Update `AppConfig` (`{developer_mode}`) and persist `wadm-config.json`. |

### 2.12 Terminal WS (`/api/terminal/ws`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET (upgrade) | `/api/terminal/ws` | Admin + `developer_mode` | Interactive PTY WebSocket terminal session. Requires **Admin** role AND `developer_mode: true` in `AppConfig` (`403` otherwise). Supports `wadm_token` cookie, `Authorization: Bearer`, `Sec-WebSocket-Protocol`, or `?token=`. Control frames `RESIZE:<cols>x<rows>` (`1..=500` × `1..=200`) resize the PTY and are not forwarded to the shell. |

### 2.13 Logs & Audit (`/api/logs*`, `/api/audit-logs`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/logs` | Operator | Return in-memory WADM application log entries. |
| POST | `/api/logs/clear` | Admin | Clear the in-memory WADM log store. |
| GET | `/api/audit-logs` | Operator | Query paginated WADM audit log entries. |

### 2.14 Jobs (`/api/jobs*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/jobs` | Operator | List recent background jobs (up to 50). |
| GET | `/api/jobs/{id}` | Operator | Get a single job's status and accumulated logs. |
| GET | `/api/jobs/{id}/stream` | Operator | SSE stream of `JobLogEvent` frames (`data:` JSON). Supports `Sec-WebSocket-Protocol` / `?token=` fallback. |

### 2.15 Plugins (`/api/plugins/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/plugins` | Viewer | List installed plugins. |
| GET | `/api/plugins/{id}` | Viewer | Get details for an installed plugin. |
| POST | `/api/plugins/{id}/enable` | Operator | Start/enable an installed plugin. |
| POST | `/api/plugins/{id}/disable` | Operator | Stop/disable an installed plugin. |
| POST | `/api/plugins/{id}/rpc` | Operator | Forward a JSON-RPC payload to a running plugin. |
| POST | `/api/plugins/{id}/ping` | Operator | Ping a running plugin. |
| GET | `/api/plugins/store` | Viewer | List Store catalog items with local install/update status. |
| POST | `/api/plugins/store/refresh` | Admin | Force-refresh the remote Plugin Store catalog. |
| POST | `/api/plugins/store/{id}/install` | Admin | Queue plugin installation from the Store (`202` `JobActionResponse`). |
| POST | `/api/plugins/store/{id}/update` | Admin | Queue plugin update from the Store (`202` `JobActionResponse`). |
| DELETE | `/api/plugins/store/{id}` | Admin | Queue plugin uninstallation (`202` `JobActionResponse`). |

### 2.16 Users — WADM Identity (`/api/users*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/users` | Admin | List WADM users. |
| POST | `/api/users` | Admin | Create a WADM user (`{username, password, role}`). |
| POST | `/api/users/{id}/role` | Admin | Update a WADM user's role (`{role}`). |
| POST | `/api/users/{id}/password` | Admin | Reset a WADM user's password (`{password}`). |
| DELETE | `/api/users/{id}` | Admin | Delete a WADM user. |

### 2.17 SSL (`/api/ssl/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/ssl/config` | Viewer | Return SSL configuration, certificate existence, `days_left`, and `is_expired`. |
| POST | `/api/ssl/self-signed` | Admin | Generate a 10-year self-signed certificate (`{domain?}`). |
| POST | `/api/ssl/custom` | Admin | Validate and save custom PEM cert/key (`{cert_pem, key_pem, domain?}`). |
| POST | `/api/ssl/letsencrypt` | Admin | Queue a Let's Encrypt ACME job (`{domain, email, challenge?, per_domain?}`); `challenge` is `http-01` (default) or `dns-01`, and `per_domain: true` issues/upserts a per-domain SNI `DomainCertificate` and reloads `SniCertResolver` instead of overwriting the panel cert. `*.` domains require `dns-01` (`400` otherwise); `dns-01` without a connected provider returns `409` with `fix`; a domain outside connected zones returns `400`. Returns `{status, job_id, message}`. |
| POST | `/api/ssl/toggle` | Admin | Enable/disable panel HTTPS and `force_https` / `auto_renew` (`{enabled, force_https, auto_renew?}`). |
| GET | `/api/ssl/certificates` | Viewer | List per-domain SNI TLS certificates (`DomainCertificate[]`). |
| POST | `/api/ssl/certificates` | Admin | Create or update a per-domain SNI TLS certificate (`{domain, mode: "self_signed"\|"custom_cert", cert_pem?, key_pem?, email?, auto_renew?}`), sync covered site `ssl_enabled`, and hot-reload the SNI resolver (`201`). |
| DELETE | `/api/ssl/certificates/{id}` | Admin | Delete a per-domain SNI TLS certificate by `id`, remove its cert/key files, sync covered site `ssl_enabled`, and hot-reload the SNI resolver (`404` if missing). |

### 2.18 Reverse Proxy (`/api/proxy/routes*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/proxy/routes` | Operator | List configured reverse-proxy routes. |
| POST | `/api/proxy/routes` | Admin | Create or update a `ProxyRoute` (`201`). |
| DELETE | `/api/proxy/routes/{app_id}` | Admin | Delete a reverse-proxy route by `app_id`. |

### 2.19 Cluster (`/api/cluster/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/cluster/nodes` | Viewer | List registered cluster nodes with live connection status. |
| POST | `/api/cluster/nodes/generate-token` | Admin | Generate a 1-hour agent join token (`{token, command, expires_at}`). |
| GET | `/api/cluster/nodes/{id}` | Viewer | Get a single cluster node's details and live connection status. |
| DELETE | `/api/cluster/nodes/{id}` | Admin | Disconnect tunnel and remove a cluster node. |
| GET (WS) | `/api/cluster/tunnel` | none (node/join token) | WebSocket tunnel endpoint for remote WADM agents. Bypasses user JWT auth; validates `?token=`, `?wadm_token=`, `Authorization: Bearer`, or `Sec-WebSocket-Protocol` against node/join tokens. |
| GET | `/api/cluster/nodes/{id}/stats` | Viewer | Proxy `get_stats` to a connected cluster node. |
| GET | `/api/cluster/nodes/{id}/system` | Viewer | Proxy `get_system_info` to a connected cluster node. |
| GET | `/api/cluster/nodes/{id}/services` | Viewer | Proxy `list_services` to a connected cluster node. |
| POST | `/api/cluster/nodes/{id}/services/{name}` | Operator | Forward a service action (`{action}`) to a connected cluster node. |
| GET | `/api/cluster/nodes/{id}/jobs` | Operator | List jobs on a connected cluster node. |
| POST | `/api/cluster/nodes/{id}/jobs` | Admin | Execute a job (`{cmd, description?}`) on a connected cluster node. |
| POST | `/api/cluster/nodes/{id}/command` | Admin | Execute a shell command (`{cmd}`) on a connected cluster node. |

### 2.20 DNS (`/api/dns/*`)

All DNS endpoints are **Admin** only (`RequireAdmin`). Errors are `{error, fix}` JSON; `409` means a precondition is missing (no provider connected, mailserver not running) and `fix` says what to do. Provider API tokens are never returned. Supported providers: `cloudflare`, `hetzner`.

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/dns/providers` | Admin | `[{provider, connected}]` for `cloudflare` and `hetzner`. |
| PUT | `/api/dns/providers/{provider}` | Admin | Body `{token}`. Verifies the token for `cloudflare` or `hetzner`, stores it encrypted (replacing any other active provider token), returns `{zones}`. Returns `404` for unknown providers. |
| DELETE | `/api/dns/providers/{provider}` | Admin | Forget the stored token for `cloudflare` or `hetzner` (`404` for unknown providers). |
| GET | `/api/dns/zones` | Admin | List zones the token can read. |
| GET | `/api/dns/zones/{id}/records` | Admin | List DNS records of one zone. |
| POST | `/api/dns/plans` | Admin | Body `{kind: "panel"\|"mail"\|"app", domain, app_id?, host?, ip?, ip6?}`. Computes and stores a plan without writing to DNS. |
| GET | `/api/dns/plans/{id}` | Admin | Current plan with per-item state. |
| POST | `/api/dns/plans/{id}/apply` | Admin | Body `{overwrite?: [item index]}`. Queues an apply job → `{job_id}`. |
| POST | `/api/dns/plans/{id}/revert` | Admin | Queues a revert job (only items the plan created or updated) → `{job_id}`. |
| GET | `/api/dns/plans/{id}/verify` | Admin | Verification checklist `{checks: [{id, label, status: ok\|pending\|manual\|warn, fix?, link?}]}`. |

### 2.21 Sites (`/api/sites/*`)

Sites run isolated per-site Nginx (`1.24`, `1.26`, `1.27`) and optional PHP-FPM (`8.1`, `8.2`, `8.3`, `8.4`, `pm = ondemand`) containers routed via `ProxyDatabase`. All mutations are audited; `docroot` is returned only to Operator and Admin callers. Each `Site` record includes `aliases` (up to 16 normalized domain aliases routed to the same upstream) and `ssl_enabled` (`bool`, reflecting stored site SSL or active panel TLS coverage for `domain`).

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/sites/runtimes` | Viewer | Return curated Nginx/PHP version catalog (`nginx`, `php`, `default_nginx`, `default_php`) and `docker_available`. |
| GET | `/api/sites` | Viewer | List all configured sites (`docroot` omitted for Viewers; `ssl_enabled` includes active panel TLS coverage). |
| POST | `/api/sites` | Operator | Create a site (`{domain, aliases?, runtime_kind, nginx_version?, php_version?, memory_limit_mb?, cpus?}`) and queue `site_create` job (`202` `{job_id, site}`). |
| GET | `/api/sites/{id}` | Viewer | Get a single site (`docroot` omitted for Viewers; `ssl_enabled` includes active panel TLS coverage). |
| PATCH | `/api/sites/{id}/runtime` | Operator | Switch Nginx version, PHP version, resource limits, or domain aliases (`{nginx_version?, php_version?, memory_limit_mb?, cpus?, aliases?}`); queues `site_runtime` job (`202` `{job_id, site}`). |
| POST | `/api/sites/{id}/{action}` | Operator | Lifecycle action (`start`, `stop`, `restart`); queues `site_action` job (`202` `{job_id, site}`). |
| GET | `/api/sites/{id}/config` | Operator | Read per-site PHP directives and custom `nginx` server-block rules. |
| PUT | `/api/sites/{id}/config` | Operator | Validate and apply `SiteConfig`; runs `nginx -t` inside the container and rolls back with line diagnostics (`400`) on failure. |
| GET | `/api/sites/{id}/logs` | Operator | Tail site logs (`?kind=access\|error\|php-fpm&lines=200`). |
| DELETE | `/api/sites/{id}` | Operator | Remove container stack and proxy route (`?purge=true` also deletes document root); queues `site_delete` job (`202`). |

### 2.22 UI Layout Preferences (`/api/ui/preferences`)

Stores per-user sidebar navigation order, pinned/hidden nav items, and dashboard widget order/visibility in `wadm.db` (max 32 KB JSON).

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/ui/preferences` | Viewer | Return `{layout: UiLayoutPreferences \| null}` for the current authenticated user. |
| PUT | `/api/ui/preferences` | Viewer | Validate and save the caller's `UiLayoutPreferences` (`sidebar_order`, `sidebar_groups`, `pinned_ids`, `hidden_nav_ids`, `dashboard_widgets`, `hidden_widget_ids`) and return `{layout}`. |
| DELETE | `/api/ui/preferences` | Viewer | Reset the caller's layout preferences to defaults. |

---

## 3. WADM Korgan Admin API (`/api/korgan/*`)

Base path: `/api/korgan`. All routes are protected by WADM's `Auth` middleware (accepting HS256 or bridged Korgan EdDSA tokens) and require **Admin** (`RequireAdmin`).

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/korgan/status` | Admin | Return embedded Korgan IAM status (`backend_mode`, `storage`, `ready`, `readiness_error?`, `environment`, `bootstrapped`, `has_admin_user`, `user_count`, `audit_log_count`, `jwks`). |
| POST | `/api/korgan/bootstrap` | Admin | Bootstrap Korgan IAM: create initial superadmin user (`{email, password, username?}`). |
| POST | `/api/korgan/audit/verify` | Admin | Verify the integrity of the Korgan audit log hash chain. Returns `{"valid": bool, "verified_count": number, "broken_link"?: {"record_index": number, "log_id": string, "reason": string}}`. |
| GET | `/api/korgan/audit-logs` | Admin | List paginated Korgan audit log entries (`?page=1&per_page=20`, `per_page` in `1..=100`). |
| POST | `/api/korgan/users/{id}/unlock` | Admin | Unlock a locked Korgan user account by UUID (`{id, email, unlocked}`). |

---

## 4. Embedded Korgan IAM API (`/api/v1/*` & Operational Routes)

Bridged via `src/korgan/bridge.rs` to `crates/korgan/src/adapters/inbound/http/router.rs`.
Route count: **34** Korgan `router.rs` `/api/v1/*` routes + **1** WADM bridge-intercepted route (`GET /api/v1/auth/registration-status`) + **8** operational/docs routes in §4.9 = **43** total bridged routes (note: `/docs` also serves `/docs/{tail:.*}` assets).
All protected `/api/v1/*` endpoints require a Korgan **EdDSA** JWT (via `Authorization: Bearer` or `__Host-access_token` cookie, subject to the Hybrid Rejection Rule in §1.4). `StepUp` requires a recent `auth_time` (<= 15 minutes) and `mfa`/`passkey` in `amr` when enrolled.

### 4.1 Auth (`/api/v1/auth/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/auth/registration-status` | none | Intercepted by `KorganBridge`: returns `{"registration_open": bool}` reflecting `WADM_ALLOW_REGISTRATION`. |
| POST | `/api/v1/auth/register` | none | Register a new user. **Closed by default** (`403`, `AUTH_FORBIDDEN` RFC 9457) in `KorganBridge` unless `WADM_ALLOW_REGISTRATION` is truthy. |
| POST | `/api/v1/auth/login` | none | Password login; returns tokens (or sets `__Host-access_token` / `__Host-refresh_token` cookies) or an MFA challenge. |
| POST | `/api/v1/auth/mfa/verify` | none | Complete MFA login challenge (`{mfa_ticket, code, device_name?}`). |
| POST | `/api/v1/auth/refresh` | none | Rotate refresh token (`__Host-refresh_token` cookie for web clients or `refresh_token` body for mobile/CLI). |
| POST | `/api/v1/auth/verify-email` | none | Verify email address using verification token (`{token}`). |
| POST | `/api/v1/auth/logout` | EdDSA (`AuthUser`) | Revoke the current session and clear cookies (`204`). |
| POST | `/api/v1/auth/ws-ticket` | EdDSA (`AuthUser`) | Issue a single-use ephemeral WebSocket ticket (`{ticket, expires_in}`). |
| POST | `/api/v1/auth/ws-ticket/verify` | none / gateway secret | Verify and consume a WebSocket ticket (requires `x-gateway-secret` header when `ws_gateway_secret` is configured). |

### 4.2 OAuth2 Social Login (`/api/v1/auth/oauth/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/auth/oauth/{provider}/url` | none | Generate OAuth2 authorization URL and set `__Host-oauth_state` CSRF cookie (`google`, `github`, `apple`). |
| GET | `/api/v1/auth/oauth/{provider}/callback` | none | Handle OAuth2 redirect callback (`?code=&state=`). |
| POST | `/api/v1/auth/oauth/{provider}/callback` | none | Handle Apple `form_post` OAuth2 callback (`code`, `state` form fields). |

### 4.3 Passkeys (`/api/v1/auth/passkeys/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/auth/passkeys/register/start` | EdDSA (`StepUpUser`) | Begin WebAuthn passkey registration ceremony. |
| POST | `/api/v1/auth/passkeys/register/finish` | EdDSA (`StepUpUser`) | Finish WebAuthn passkey registration ceremony (`201`). |
| POST | `/api/v1/auth/passkeys/login/start` | none | Begin discoverable WebAuthn passkey authentication ceremony. |
| POST | `/api/v1/auth/passkeys/login/finish` | none | Finish discoverable WebAuthn passkey authentication ceremony and issue tokens. |

### 4.4 Password (`/api/v1/password/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/password/forgot` | none | Request a password reset email (anti-enumeration). |
| POST | `/api/v1/password/reset` | none | Reset password using a single-use reset token. |
| POST | `/api/v1/password/change` | EdDSA (`StepUpUser`) | Change the authenticated caller's password and revoke other active sessions. |

### 4.5 MFA (`/api/v1/mfa/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/mfa/setup` | EdDSA (`StepUpUser`) | Generate TOTP secret and QR SVG to begin MFA setup. |
| POST | `/api/v1/mfa/enable` | EdDSA (`StepUpUser`) | Verify TOTP code, enable MFA, and return backup codes. |
| POST | `/api/v1/mfa/disable` | EdDSA (`StepUpUser`) | Disable MFA after verifying `current_password`. |

### 4.6 Sessions (`/api/v1/sessions*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/sessions` | EdDSA (`AuthUser`) | List the caller's active sessions (`?limit=&offset=`). |
| DELETE | `/api/v1/sessions` | EdDSA (`StepUpUser`) | Revoke all active sessions except the current one (`204`). |
| DELETE | `/api/v1/sessions/{id}` | EdDSA (`AuthUser`) | Revoke a specific session owned by the caller (`204`). |

### 4.7 Users / Me (`/api/v1/users/me*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/users/me` | EdDSA (`AuthUser`) | Return the authenticated caller's profile. |
| PATCH | `/api/v1/users/me` | EdDSA (`AuthUser`) | Update the authenticated caller's profile (`{username}`). |
| DELETE | `/api/v1/users/me` | EdDSA (`StepUpUser`) | Schedule the caller's account for deletion after the grace period. |
| POST | `/api/v1/users/me/deletion/cancel` | EdDSA (`PendingDeletionAuthUser`) | Cancel a pending account deletion during the grace period. |
| GET | `/api/v1/users/me/export` | EdDSA (`StepUpUser`) | Export personal data bundle (KVKK/GDPR JSON). |
| GET | `/api/v1/users/me/passkeys` | EdDSA (`AuthUser`) | List passkeys registered for the authenticated user. |
| DELETE | `/api/v1/users/me/passkeys/{id}` | EdDSA (`StepUpUser`) | Delete a passkey credential owned by the caller (`204`). |

### 4.8 Admin Users (`/api/v1/admin/users*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/admin/users` | EdDSA (`AdminUser`) | List Korgan users (`?page=&per_page=`). |
| POST | `/api/v1/admin/users/{id}/ban` | EdDSA (`AdminUser` + `StepUpUser`) | Suspend/ban a user and revoke all active sessions. |
| POST | `/api/v1/admin/users/{id}/unban` | EdDSA (`AdminUser` + `StepUpUser`) | Restore a suspended user account to active status. |

### 4.9 Operational & Documentation Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | none | Liveness health check (`health::live`). |
| GET | `/health/live` | none | Liveness probe. |
| GET | `/health/ready` | none | Readiness probe (verifies database/store readiness). |
| GET | `/metrics` | none (loopback-only by default) | Prometheus-format metrics exposition. Restricted to loopback clients unless `WADM_METRICS_PUBLIC=1` or `true` (disabled on this listener if Korgan uses a dedicated `metrics_addr`). |
| GET | `/.well-known/jwks.json` | none | JWKS document publishing Korgan's EdDSA public keys. |
| GET | `/openapi.json` | none | OpenAPI 3.1 specification for the Embedded Korgan IAM API (when docs are enabled). |
| GET | `/api-docs/openapi.json` | none | OpenAPI 3.1 specification alias (when docs are enabled). |
| GET | `/docs` | none | Embedded Scalar interactive API documentation UI (and `/docs/{tail:.*}` assets, when docs are enabled). |

---

## 5. Cross-Cutting Notes

- **Error format:**
  - **WADM endpoints (`/api/*`, `/api/korgan/*`):** Errors typically return JSON `{"error": "<message>"}` (some handlers return `{"error": "...", "message": "..."}` or `{"error": "...", "fix": "..."}` on DNS/SSL/Sites, and `AdminApiError` on `/api/korgan/*` returns `{"error": "<kind>", "code": "<CODE>", "detail": "<message>"}`). Auth failures return `401`; insufficient role returns `403`; missing resources return `404`.
  - **Embedded Korgan IAM (`/api/v1/*` and bridge errors):** All non-2xx responses conform to RFC 9457 `application/problem+json` (`{type, title, status, detail, instance, code, timestamp, ...}`).
- **Cookies & `WADM_SECURE_COOKIE`:**
  - **WADM HS256 cookie (`wadm_token`):** Set by `POST /api/auth/login` and `POST /api/auth/setup/confirm` with `HttpOnly`, `SameSite=Strict`, `Path=/`, `Max-Age=86400`. The `Secure` attribute defaults to `true` only when the incoming request scheme is `https` (directly or via `X-Forwarded-Proto: https`), and is `false` on plain HTTP so LAN HTTP logins work unless forced on via `WADM_SECURE_COOKIE=1` or `WADM_SECURE_COOKIE=true`.
  - **Korgan EdDSA cookies (`__Host-access_token`, `__Host-refresh_token`, `__Host-oauth_state`):** Use the RFC 6265bis `__Host-` prefix (`Secure`, `HttpOnly`, `Path=/`, no `Domain`).
- **JWT transport precedence:**
  - On **WADM `/api/*` and `/api/korgan/*`**, `wadm_token` cookie takes precedence over `Authorization: Bearer` (and WebSocket/SSE `?token=` / `Sec-WebSocket-Protocol` fallback), which in turn takes precedence over `__Host-access_token`.
  - On **Korgan `/api/v1/*`**, the **Hybrid Rejection Rule** rejects any request carrying both `Authorization: Bearer` and `__Host-access_token` with HTTP `401`.
- **SSE endpoints:** `/api/stats/stream` and `/api/jobs/{id}/stream` emit `text/event-stream` with `data:` JSON frames and support `Sec-WebSocket-Protocol` or `?token=` query-parameter auth fallback.
- **WebSocket endpoints:** `/api/terminal/ws` requires **Admin** role + `developer_mode: true`, accepts `wadm_token` cookie, `Authorization: Bearer`, `Sec-WebSocket-Protocol`, or `?token=`, echoes the offered `Sec-WebSocket-Protocol`, and interprets `RESIZE:<cols>x<rows>` control frames (`1..=500` × `1..=200`) without forwarding them to the PTY shell. `/api/cluster/tunnel` authenticates cluster agents using join/node tokens.
- **Korgan audit chain:** `POST /api/korgan/audit/verify` recomputes hash-chain links over Korgan's audit log and returns `{"valid": bool, "verified_count": number, "broken_link"?: {"record_index": number, "log_id": string, "reason": string}}` (`broken_link` is omitted when `valid` is `true`).
