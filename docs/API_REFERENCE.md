# WADM & Korgan IAM API Reference

**Version:** WADM v0.99.0 · Korgan IAM v0.26.1
**Source of truth:** `src/api/mod.rs`, `src/korgan/admin_api.rs`, `crates/korgan/src/adapters/inbound/http/router.rs`

---

## 1. Authentication & RBAC Model

### 1.1 Roles

WADM and Korgan share a three-tier role model. Role names are identical across both planes but are resolved from different token issuers.

| Role | Capability |
|------|-----------|
| `Viewer` | Read-only access to telemetry, listings, logs, audit logs, config read, Korgan status. |
| `Operator` | Viewer capabilities plus mutating operations on packages, services, firewall, Docker, databases, apps, files, config, jobs, plugins, SSL, proxy routes, terminal access. |
| `Admin` | Operator capabilities plus user/group management, system maintenance (updates, reboot, cron, hosts), Korgan user administration, bootstrap, audit verification, and all IAM admin operations. |

### 1.2 WADM HS256 JWT

WADM issues its own JWTs using HS256 (symmetric HMAC). Tokens are accepted on the WADM Control Plane (`/api/*`) and the WADM Korgan Admin API (`/api/korgan/*`). The signing secret is configured via WADM server configuration. Claims include `sub` (username), `role`, and standard `exp`/`iat`.

WADM HS256 tokens are presented via:

- `Authorization: Bearer <token>` header, or
- `__Host-access_token` cookie (HTTP-only, secure, SameSite=Strict).

### 1.3 Korgan EdDSA JWT

The embedded Korgan IAM issues EdDSA (Ed25519) JWTs. Public keys are published at `/.well-known/jwks.json`. Korgan tokens are accepted on the Embedded Korgan IAM API (`/api/v1/*`) and validated against the JWKS. Korgan tokens set the `__Host-access_token` cookie on successful login through the Korgan auth routes.

Korgan claims include `sub` (user ID), `role`, `session_id`, `exp`, `iat`, and `iss`.

### 1.4 Hybrid Rejection Rule

Both token types MAY be present on a request (e.g., `Authorization` header carrying an HS256 token and `__Host-access_token` cookie carrying an EdDSA token, or vice versa). The **hybrid rejection rule** applies:

- If a request carries **both** an `Authorization: Bearer` token **and** a `__Host-access_token` cookie, and the two tokens are of **different types** (one HS256, one EdDSA), the request is **rejected with HTTP 401** regardless of validity of either token. This prevents confused-deputy attacks across the two trust domains.
- If both credentials are present and are of the **same** type, the `Authorization` header takes precedence and the cookie is ignored.
- If only one credential is present, it is validated according to its type and the route's accepted issuer set.

Routes on the WADM Control Plane accept only HS256 tokens. Routes on the Embedded Korgan IAM API accept only EdDSA tokens. The WADM Korgan Admin API (`/api/korgan/*`) accepts only HS256 tokens (it is a WADM-operated surface).

### 1.5 Unauthenticated Routes

The following routes do not require authentication:

- Embedded Korgan IAM: `/health`, `/health/live`, `/health/ready`, `/metrics`, `/.well-known/jwks.json`, `/openapi.json`, `/api-docs/openapi.json`, `/docs`, and all `/api/v1/auth/*`, `/api/v1/oauth/*`, `/api/v1/passkeys/*` (login/registration ceremonies), `/api/v1/password/*` (reset flow).
- WADM Control Plane: `/api/auth/login`, `/api/auth/refresh`, `/api/auth/logout`.

---

## 2. WADM Control Plane (`/api/*`)

Base path: `/api`. All routes require HS256 JWT unless noted. Role requirements are stated per route group.

### 2.1 Auth (`/api/auth/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| POST | `/api/auth/login` | none | Authenticate with username/password. Returns HS256 JWT and sets `__Host-access_token`. |
| POST | `/api/auth/refresh` | none | Refresh an existing HS256 JWT. Returns new token. |
| POST | `/api/auth/logout` | none | Invalidate the current session and clear `__Host-access_token`. |
| GET | `/api/auth/me` | Viewer | Return the authenticated principal's profile and role. |

### 2.2 Telemetry

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/stats` | Viewer | Snapshot of system telemetry (CPU, memory, disk, network, load). |
| GET | `/api/stats/stream` | Viewer | Server-Sent Events stream of telemetry snapshots. Emits `data:` frames containing JSON telemetry objects. |

### 2.3 System & Maintenance

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/system` | Viewer | System information (hostname, kernel, uptime, WADM version). |
| POST | `/api/system/update` | Admin | Trigger system package update. |
| POST | `/api/system/reboot` | Admin | Reboot the host. |
| GET | `/api/system/dependencies` | Viewer | List system dependencies and their status. |
| POST | `/api/system/dependencies/install` | Admin | Install a declared system dependency. |
| GET | `/api/system/users` | Viewer | List system (OS-level) users. |
| POST | `/api/system/users` | Admin | Create a system user. |
| DELETE | `/api/system/users/{name}` | Admin | Delete a system user. |
| GET | `/api/system/groups` | Viewer | List system (OS-level) groups. |
| POST | `/api/system/groups` | Admin | Create a system group. |
| DELETE | `/api/system/groups/{name}` | Admin | Delete a system group. |
| GET | `/api/system/cron` | Viewer | List cron entries. |
| POST | `/api/system/cron` | Admin | Create a cron entry. |
| DELETE | `/api/system/cron/{id}` | Admin | Delete a cron entry. |
| GET | `/api/system/hosts` | Viewer | Return `/etc/hosts` entries. |

### 2.4 Packages

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/packages` | Viewer | List installed packages. |
| GET | `/api/packages/search?q=` | Viewer | Search available packages. |
| POST | `/api/packages/install` | Operator | Install a package by name. |
| POST | `/api/packages/remove` | Operator | Remove a package by name. |
| POST | `/api/packages/update` | Operator | Upgrade a package by name. |

### 2.5 Services

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/services` | Viewer | List systemd services and their state. |
| POST | `/api/services/{name}/start` | Operator | Start a service. |
| POST | `/api/services/{name}/stop` | Operator | Stop a service. |
| POST | `/api/services/{name}/restart` | Operator | Restart a service. |
| POST | `/api/services/{name}/enable` | Operator | Enable a service at boot. |
| POST | `/api/services/{name}/disable` | Operator | Disable a service at boot. |

### 2.6 Firewall

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/firewall/rules` | Viewer | List firewall rules. |
| POST | `/api/firewall/rules` | Operator | Create a firewall rule. |
| DELETE | `/api/firewall/rules/{id}` | Operator | Delete a firewall rule. |
| POST | `/api/firewall/reload` | Operator | Reload firewall configuration. |

### 2.7 Docker

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/docker/containers` | Viewer | List containers. |
| POST | `/api/docker/containers/{id}/start` | Operator | Start a container. |
| POST | `/api/docker/containers/{id}/stop` | Operator | Stop a container. |
| POST | `/api/docker/containers/{id}/restart` | Operator | Restart a container. |
| GET | `/api/docker/images` | Viewer | List images. |
| POST | `/api/docker/images/pull` | Operator | Pull an image. |
| GET | `/api/docker/networks` | Viewer | List Docker networks. |
| GET | `/api/docker/volumes` | Viewer | List Docker volumes. |

### 2.8 Databases (`/api/db/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/db` | Viewer | List managed database instances. |
| POST | `/api/db` | Operator | Create a database instance. |
| DELETE | `/api/db/{id}` | Operator | Delete a database instance. |
| GET | `/api/db/{id}/backups` | Viewer | List backups for an instance. |
| POST | `/api/db/{id}/backups` | Operator | Create a backup. |
| POST | `/api/db/{id}/restore` | Operator | Restore from a backup. |

### 2.9 App Store

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/apps` | Viewer | List installed apps. |
| GET | `/api/apps/catalog` | Viewer | List available apps in the catalog. |
| POST | `/api/apps/install` | Operator | Install an app from the catalog. |
| POST | `/api/apps/{id}/uninstall` | Operator | Uninstall an app. |
| POST | `/api/apps/{id}/start` | Operator | Start an app. |
| POST | `/api/apps/{id}/stop` | Operator | Stop an app. |

### 2.10 Files (`/api/files/*`)

Every file endpoint requires at least **Operator** (a Viewer receives `403`). A path that hits the denylist (credential stores, host keys, WADM's own secrets) or, for Operators, lies outside `WADM_FILE_ROOTS` is rejected with `400` for reads and writes alike. See ADR-0005.

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/files/list?path=` | Operator | List directory contents. |
| GET | `/api/files/read?path=` | Operator | Read a file's contents. |
| POST | `/api/files/write` | Operator | Write a file. Body: `{path, content}`. |
| POST | `/api/files/create` | Operator | Create a file or directory. Body: `{path, is_dir}`. |
| DELETE | `/api/files/delete?path=` | Admin | Delete a file or directory. |
| POST | `/api/files/upload` | Operator | Multipart upload. |
| GET | `/api/files/download?path=` | Operator | Download a file. |

### 2.11 Config

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/config` | Viewer | Return the effective WADM configuration (secrets redacted). |
| PUT | `/api/config` | Operator | Replace the WADM configuration. |

### 2.12 Terminal WS

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET (upgrade) | `/api/terminal/ws` | Operator | WebSocket terminal session. The client sends raw keystrokes as text frames and may send resize control frames prefixed `RESIZE:<cols>x<rows>` (e.g., `RESIZE:120x40`). The server echoes command output as text frames. Requires HS256 JWT via header or cookie; the hybrid rejection rule applies. |

### 2.13 Logs & Audit

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/logs` | Viewer | List available log sources. |
| GET | `/api/logs/{source}` | Viewer | Tail a log source. |
| GET | `/api/audit-logs` | Viewer | List WADM audit log entries. |

### 2.14 Jobs

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/jobs` | Viewer | List jobs and their states. |
| GET | `/api/jobs/{id}` | Viewer | Get a single job's status and result. |
| POST | `/api/jobs` | Operator | Enqueue a job. |
| DELETE | `/api/jobs/{id}` | Operator | Cancel a job. |
| GET | `/api/jobs/{id}/stream` | Viewer | SSE stream of job progress events for the given job. |

### 2.15 Plugins

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/plugins` | Viewer | List installed plugins. |
| POST | `/api/plugins/install` | Operator | Install a plugin. |
| POST | `/api/plugins/{id}/enable` | Operator | Enable a plugin. |
| POST | `/api/plugins/{id}/disable` | Operator | Disable a plugin. |
| DELETE | `/api/plugins/{id}` | Operator | Uninstall a plugin. |

### 2.16 Users (WADM Identity)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/users` | Admin | List WADM users. |
| POST | `/api/users` | Admin | Create a WADM user. |
| GET | `/api/users/{id}` | Admin | Get a WADM user. |
| PUT | `/api/users/{id}` | Admin | Update a WADM user. |
| DELETE | `/api/users/{id}` | Admin | Delete a WADM user. |

### 2.17 SSL (`/api/ssl/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/ssl/certificates` | Viewer | List managed certificates. |
| POST | `/api/ssl/certificates` | Admin | Issue or import a certificate. |
| DELETE | `/api/ssl/certificates/{id}` | Admin | Delete a certificate. |
| POST | `/api/ssl/renew` | Admin | Renew certificates. |
| POST | `/api/ssl/letsencrypt` | Admin | Queue a Let's Encrypt job. Body `{domain, email, challenge?}`; `challenge` is `http-01` (default) or `dns-01`. `*.` domains require `dns-01` (`400` otherwise); `dns-01` without a connected provider answers `409` with a `fix` text; a domain outside the connected zones answers `400`. Returns `{job_id}`. |

### 2.18 Reverse Proxy

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/proxy/routes` | Viewer | List reverse-proxy routes. |
| POST | `/api/proxy/routes` | Operator | Create a proxy route. |
| PUT | `/api/proxy/routes/{id}` | Operator | Update a proxy route. |
| DELETE | `/api/proxy/routes/{id}` | Operator | Delete a proxy route. |

### 2.19 Cluster (`/api/cluster/*`)

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/cluster/nodes` | Viewer | List cluster nodes and their status. |
| POST | `/api/cluster/join` | Admin | Join the local node to a cluster. |
| POST | `/api/cluster/leave` | Admin | Remove the local node from the cluster. |
| GET | `/api/cluster/status` | Viewer | Return cluster health summary. |

### 2.20 DNS (`/api/dns/*`)

All DNS endpoints are **Admin** only. Errors are `{error, fix}` JSON; `409` means a precondition is missing (no provider connected, mailserver not running) and `fix` says what to do. The Cloudflare token is never returned.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/dns/providers` | `[{provider, connected}]`. |
| PUT | `/api/dns/providers/cloudflare` | Body `{token}`. Verifies the token and zone permissions, stores it encrypted, returns `{zones}`. |
| DELETE | `/api/dns/providers/cloudflare` | Forget the stored token. |
| GET | `/api/dns/zones` | Zones the token can read. |
| GET | `/api/dns/zones/{id}/records` | Records of one zone. |
| POST | `/api/dns/plans` | Body `{kind: "panel"\|"mail"\|"app", domain, app_id?, host?, ip?, ip6?}`. Computes and stores a plan; writes nothing to DNS. A mail plan may generate the DKIM key and restart the `mailserver` container; an app plan reads `dns_records` and `internal_web_port` from the app manifest. |
| GET | `/api/dns/plans/{id}` | Current plan with per-item state. |
| POST | `/api/dns/plans/{id}/apply` | Body `{overwrite?: [item index]}`. Queues an apply job → `{job_id}`. |
| POST | `/api/dns/plans/{id}/revert` | Queues a revert job (only items the plan created or updated). |
| GET | `/api/dns/plans/{id}/verify` | Verification checklist `[{id, label, status: ok\|pending\|manual\|warn, fix?, link?}]`. |

App Store addition: `POST /api/apps/mailserver/update-stack` (Admin) rewrites an existing Mailserver stack to the pinned image and config volume and re-runs `docker compose up`.

---

## 3. WADM Korgan Admin API (`/api/korgan/*`)

Base path: `/api/korgan`. All routes require HS256 JWT. Roles as stated.

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | `/api/korgan/status` | Admin | Return embedded Korgan IAM status (version, health, user count, key rotation info). |
| POST | `/api/korgan/bootstrap` | Admin | Bootstrap Korgan IAM: create initial admin user and provision signing keys. |
| POST | `/api/korgan/audit/verify` | Admin | Verify the integrity of the Korgan audit log chain. Returns verification result and any broken link indices. |
| GET | `/api/korgan/audit-logs` | Admin | List Korgan audit log entries (proxied from the embedded IAM). |
| POST | `/api/korgan/users/{id}/unlock` | Admin | Unlock a Korgan user account that was locked after failed login attempts. |

---

## 4. Embedded Korgan IAM API (`/api/v1/*`)

Base path: `/api/v1`. All routes accept EdDSA JWT unless noted. Routes marked "none" are unauthenticated. Route count: **34** `/api/v1/*` endpoints (plus 8 operational/docs routes in §4.9 = **42** total bridged routes).

### 4.1 Auth (`/api/v1/auth/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/auth/registration-status` | none | `{"registration_open": bool}`; reflects `WADM_ALLOW_REGISTRATION`. |
| POST | `/api/v1/auth/register` | none | Register a new user. **Closed by default** (`403`, `AUTH_FORBIDDEN`) unless `WADM_ALLOW_REGISTRATION` is set (ADR-0006). |
| POST | `/api/v1/auth/login` | none | Password login. Returns EdDSA JWT and sets `__Host-access_token`. |
| POST | `/api/v1/auth/logout` | EdDSA | Terminate the current session. |
| POST | `/api/v1/auth/refresh` | none | Refresh an access token using the refresh token. |
| GET | `/api/v1/auth/me` | EdDSA | Return the current user's profile. |

### 4.2 OAuth (`/api/v1/oauth/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/oauth/authorize` | none | Begin OAuth authorization code flow. |
| POST | `/api/v1/oauth/token` | none | Exchange authorization code or refresh token for tokens. |
| GET | `/api/v1/oauth/userinfo` | EdDSA | Return OIDC userinfo claims. |
| POST | `/api/v1/oauth/revoke` | EdDSA | Revoke a token. |

### 4.3 Passkeys (`/api/v1/passkeys/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/passkeys/register/begin` | EdDSA | Begin WebAuthn registration ceremony. |
| POST | `/api/v1/passkeys/register/finish` | EdDSA | Finish WebAuthn registration ceremony. |
| POST | `/api/v1/passkeys/authenticate/begin` | none | Begin WebAuthn authentication ceremony. |
| POST | `/api/v1/passkeys/authenticate/finish` | none | Finish WebAuthn authentication ceremony. |
| GET | `/api/v1/passkeys` | EdDSA | List the current user's registered passkeys. |
| DELETE | `/api/v1/passkeys/{id}` | EdDSA | Delete a registered passkey. |

### 4.4 Password (`/api/v1/password/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/password/forgot` | none | Request a password reset token. |
| POST | `/api/v1/password/reset` | none | Reset a password using a reset token. |
| POST | `/api/v1/password/change` | EdDSA | Change the current user's password. |

### 4.5 MFA (`/api/v1/mfa/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/mfa/enroll` | EdDSA | Enroll an MFA factor (TOTP). |
| POST | `/api/v1/mfa/verify` | EdDSA | Verify an MFA code. |
| POST | `/api/v1/mfa/disable` | EdDSA | Disable MFA for the current user. |

### 4.6 Sessions (`/api/v1/sessions/*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/sessions` | EdDSA | List the current user's active sessions. |
| DELETE | `/api/v1/sessions/{id}` | EdDSA | Revoke a specific session. |
| DELETE | `/api/v1/sessions` | EdDSA | Revoke all sessions except the current one. |

### 4.7 Users / Me (`/api/v1/users/me*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/users/me` | EdDSA | Return the current user's profile. |
| PUT | `/api/v1/users/me` | EdDSA | Update the current user's profile. |
| DELETE | `/api/v1/users/me` | EdDSA | Delete the current user's own account. |

### 4.8 Admin Users (`/api/v1/admin/users*`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/admin/users` | EdDSA (Admin) | List all users. |
| POST | `/api/v1/admin/users` | EdDSA (Admin) | Create a user. |
| GET | `/api/v1/admin/users/{id}` | EdDSA (Admin) | Get a user by ID. |
| PUT | `/api/v1/admin/users/{id}` | EdDSA (Admin) | Update a user. |
| DELETE | `/api/v1/admin/users/{id}` | EdDSA (Admin) | Delete a user. |

### 4.9 Operational Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | none | Overall IAM health. Returns `{"status":"ok"}` when all subsystems are healthy. |
| GET | `/health/live` | none | Liveness probe. Returns 200 while the process is running. |
| GET | `/health/ready` | none | Readiness probe. Returns 200 when the IAM is ready to serve traffic (DB reachable, keys loaded). |
| GET | `/metrics` | none | Prometheus-format metrics exposition. |
| GET | `/.well-known/jwks.json` | none | JWKS document publishing EdDSA public keys used to verify Korgan tokens. |
| GET | `/openapi.json` | none | OpenAPI specification for the Embedded Korgan IAM API. |
| GET | `/api-docs/openapi.json` | none | OpenAPI specification served under the docs path prefix. |
| GET | `/docs` | none | Swagger UI for the Embedded Korgan IAM API. |

---

## 5. Cross-Cutting Notes

- **Error format:** All errors return JSON `{"error": "<code>", "message": "<human readable>"}` with appropriate HTTP status. Authentication failures return 401; authorization failures return 403; not-found returns 404; validation errors return 422.
- **JWT transport precedence:** On WADM routes, if both `Authorization` and `__Host-access_token` are present, see §1.4. The `__Host-access_token` cookie is set with `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, and no `Domain` attribute.
- **SSE endpoints:** `/api/stats/stream` and `/api/jobs/{id}/stream` emit `text/event-stream` with `data:` frames; clients must honor `retry:` and reconnect semantics.
- **WebSocket endpoints:** `/api/terminal/ws` upgrades via `Sec-WebSocket-Protocol`. Control frames of the form `RESIZE:<cols>x<rows>` are interpreted by the server and not forwarded to the shell.
- **Korgan audit chain:** `/api/korgan/audit/verify` recomputes hash-chain links over the audit log and returns `{ "valid": true|false, "broken_at": [<indices>] }`.
