# WADM User & Integration Guide

**WADM v0.99.0** · **Korgan IAM v0.26.1**

This guide is for end users and integrators who deploy, operate, and integrate WADM (Web Application Deployment Manager) with the Korgan IAM identity layer. It covers deployment modes, the complete environment variable reference, the CLI surface, first-run setup, and operational troubleshooting.

---

## 1. Deployment Modes

WADM supports three deployment topologies. Choose one based on your environment; they can be combined (for example, a native hub with headless agents on remote nodes).

### 1.1 Native Linux (systemd)

The native installer provisions a systemd service, a dedicated system user, and the data directory. It requires root privileges.

```bash
# Install (idempotent; re-runs upgrade in place)
sudo ./scripts/install.sh

# Uninstall (removes service, binary, and optionally the data directory)
sudo ./scripts/uninstall.sh
```

The installer places the binary under `/usr/local/bin/wadm`, registers `wadm.service`, and creates `/var/lib/wadm` for persistent state. Configuration is read from an environment file at `/etc/wadm/wadm.env`; edit it and run `sudo systemctl restart wadm` to apply changes.

Default service management:

```bash
sudo systemctl status wadm
sudo systemctl restart wadm
sudo journalctl -u wadm -f
```

### 1.2 Docker

A `Dockerfile` and `docker-compose.yml` are provided at the repository root. The container exposes the HTTP port defined by `WADM_PORT` (default `8168`) and persists data through a volume mounted at `WADM_DATA_DIR`.

```yaml
services:
  wadm:
    image: ghcr.io/angrytisback/wadm:latest
    container_name: wadm
    restart: unless-stopped
    ports:
      - "8168:8168"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /proc:/proc:ro
      - /sys:/sys:ro
      - wadm_data:/var/lib/wadm
    environment:
      - RUST_LOG=info
      - WADM_DATA_DIR=/var/lib/wadm
      - WADM_PUBLIC_URL=https://wadm.example.com
    user: "100:101"
    group_add:
      - "${DOCKER_GID:-999}"
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:size=64m,mode=1777
volumes:
  wadm_data:
    driver: local
```

`DOCKER_GID` must match the group ID that owns `/var/run/docker.sock` on the host so the container user can access the socket. Determine it with:

```bash
stat -c '%g' /var/run/docker.sock
```

Set `DOCKER_GID` to that value before `docker compose up`. If you prefer not to mount the socket, omit the socket volume and disable Docker-backed app deployments; native deployments will still function.

### 1.3 Headless Cluster Agent

An agent node runs without a web UI and connects outbound to a hub. This is useful for edge nodes, DMZ hosts, or segmented networks where only the hub is publicly reachable.

```bash
wadm --agent \
  --hub-url wss://wadm-hub.example.com/api/cluster/tunnel \
  --token "$WADM_AGENT_TOKEN" \
  --name edge-node-01
```

The agent registers with the hub, receives deployment instructions, and reports status. The token must be issued by the hub and is sent as a bearer credential. Agent mode does not bind the HTTP listener; it is purely a control-plane client. Run it under systemd or as a container with the same `--agent` flags passed as the container command.

---

## 2. Environment Variable Reference

All variables below are read directly by the WADM and Korgan binaries. Values shown are defaults where applicable.

| Variable | Default | Purpose |
|---|---|---|
| `WADM_PORT` | `8168` | HTTP listen port for the hub web UI and API. |
| `WADM_DATA_DIR` | `/var/lib/wadm` | Root directory for persistent state (database, uploads, plugin data, TLS material). |
| `WADM_SETUP_TOKEN` | *(unset)* | One-time token required (`X-Setup-Token`) to claim the first administrator account during first-run setup (minimum 16 characters if supplied). When unset, WADM auto-generates a 32-hex-character random token, logs it on startup, writes it to `<data dir>/.wadm_setup_token` (mode `0600`), and deletes the file once setup completes. |
| `WADM_PUBLIC_URL` | *(unset)* | Canonical external URL of the hub (e.g. `https://wadm.example.com`). Used for cookie scope, redirects, and ACME. |
| `WADM_TRUST_PROXY` | `false` | When `true`, honor `X-Forwarded-For` / `X-Forwarded-Proto` from a trusted reverse proxy. |
| `WADM_SECURE_COOKIE` | `auto (true on HTTPS / X-Forwarded-Proto: https, false on plain HTTP)` | Force the `Secure` flag on session cookies. |
| `WADM_ALLOWED_ORIGINS` | *(unset)* | Comma-separated CORS allowlist for the WADM API (e.g. `https://wadm.example.com,https://apps.example.com`). |
| `WADM_ALLOW_REGISTRATION` | `false` | When `true`, anonymous visitors may create an IAM account (`POST /api/v1/auth/register`); the sign-in page then shows *Create Account*. Closed by default because every Korgan account is mapped to a panel role. `GET /api/v1/auth/registration-status` reports the current setting. |
| `WADM_FILE_ROOTS` | *(unset)* | `:`-separated absolute directories the file API is confined to for **Operators** (Admins are exempt). Symlinks are resolved before the check; a set-but-unusable value locks Operators out. Unset = only the denylists apply. |
| `WADM_METRICS_PUBLIC` | `false` | When `false`, `/metrics` is restricted to loopback. When `true`, it is exposed on all interfaces (see §5). |
| `WADM_PLUGINS_DIR` | `$WADM_DATA_DIR/plugins` | Directory containing installed plugins. |
| `WADM_SOCKETS_DIR` | `$WADM_DATA_DIR/sockets` | Directory for Unix domain sockets used for internal IPC. |
| `WADM_PLUGIN_CATALOG_URL` | *(unset)* | Remote catalog URL for the Plugin Store. If unset, only the bundled catalog is available. |
| `WADM_ACME_STAGING` | `false` | Use the ACME staging directory (for testing without rate limits). |
| `WADM_ACME_DIRECTORY_URL` | *(unset)* | Override the ACME directory endpoint (e.g. for a private CA or Pebble). |
| `WADM_ACME_CA_FILE` | *(unset)* | Path to a CA bundle used to verify the ACME directory server's TLS certificate. |
| `WADM_SITES_DRIVER` | `auto` | Per-site runtime driver (`auto`, `container`, or `host`). `auto` prefers Docker (`ContainerSiteDriver`) and falls back to host-native Nginx + PHP-FPM (`HostFpmSiteDriver`). |
| `WADM_CLOUDFLARE_API_BASE` | *(unset)* | **Test only.** Redirects Cloudflare API calls (one-click DNS, DNS-01) to a mock server. Read once at start-up. |
| `WADM_HETZNER_DNS_API_BASE` | *(unset)* | **Test only.** Redirects Hetzner DNS API calls to a mock server. Read once at start-up. |
| `WADM_DOH_BASE` | *(unset)* | **Test only.** DNS-over-HTTPS endpoint for the DNS verification checklist (default `https://cloudflare-dns.com/dns-query`). |
| `WADM_AGENT_TOKEN` | *(unset)* | Bearer token used by `--agent` mode to authenticate to the hub. |
| `WADM_HUB_URL` | *(unset)* | Hub URL used by `--agent` mode. Equivalent to `--hub-url`. |
| `WADM_NODE_NAME` | hostname | Node name reported to the hub by `--agent` mode. Equivalent to `--name`. |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker daemon endpoint used for container-backed app deployments. |
| `RUST_LOG` | `info` | Rust tracing filter (e.g. `info,wadm=debug,korgan=debug`). |
| `KORGAN__SERVER__CORS_ALLOWED_ORIGINS` | *(unset)* | Korgan's own CORS allowlist. Must include every origin that will call the Korgan API directly. |
| `DATABASE_URL` | *(unset)* | PostgreSQL connection string for Korgan. |
| `REDIS_URL` | *(unset)* | Redis connection string for Korgan. |

**Fail-closed pair.** `DATABASE_URL` and `REDIS_URL` must be supplied together. If either is missing while the other is set, Korgan refuses to start and logs a configuration error. Supply both or neither (neither selects the embedded in-memory store for single-node development).

---

## 3. CLI Reference

```
wadm -h
```
Print the top-level help text, listing subcommands (`korgan`, `agent`-related flags) and global options.

```
wadm -v
```
Print the version banner (`wadm 0.99.0`) and exit. Useful for compatibility checks in automation.

```
wadm --agent --hub-url <URL> --token <TOKEN> --name <NAME>
```
Start in headless cluster agent mode. See §1.3.

```
wadm korgan status
```
Query the Korgan IAM subsystem status: database and Redis connectivity, migration version, and session store health.

```
wadm korgan bootstrap --email <EMAIL> --password <PASSWORD> [--username <USERNAME>]
```
Create the initial Korgan administrator. Run once, before first login to the IAM console. The email must be syntactically valid; the password must satisfy the policy in §4.2. `--username` defaults to the local-part of the email.

```
wadm korgan audit verify
```
Verify the integrity of the Korgan audit log chain. Exits non-zero if a gap or tampering is detected. Safe to run on a live system; schedule it in your monitoring.

```
wadm korgan user unlock --email <EMAIL>
```
Clear lockout state (failed-attempt counters and temporary bans) for the given account. Does not reset the password or MFA enrollment.

---

## 4. First-Run Setup and Identity

### 4.1 First-Run Setup

On first boot, WADM serves a setup flow gated by `X-Setup-Token`. If `WADM_SETUP_TOKEN` is set (at least 16 characters), the operator must supply it to claim the administrator account. When `WADM_SETUP_TOKEN` is unset (or shorter than 16 characters), WADM auto-generates a 32-hex-character random setup token, logs it on startup, and writes it to `<data dir>/.wadm_setup_token` (mode `0600`). Once the first admin setup completes, WADM deletes `.wadm_setup_token` and permanently disables the setup endpoints. Set `WADM_SETUP_TOKEN` explicitly to a high-entropy value in automated or untrusted-network deployments.

### 4.2 Password Policy

Passwords must be at least 12 characters. Usernames are case-insensitive and are normalized to lowercase on creation and lookup; `Alice` and `alice` resolve to the same account. Avoid relying on case for uniqueness.

### 4.3 TOTP 2FA

Users may enroll a TOTP authenticator from their profile page. Enrollment produces a provisioning URI (rendered as a QR code) and a set of single-use recovery codes. Store recovery codes offline; they are shown once. Administrators can require TOTP for all accounts from the Korgan policy settings.

### 4.4 Korgan IAM Self-Service

The self-service console lets users manage their own identity:

- **Passkeys** — register and revoke WebAuthn passkeys for passwordless login.
- **MFA** — enroll TOTP, view recovery code status, and reset factors.
- **OAuth2** — link and unlink third-party OAuth2 identities configured by the administrator.
- **KVKK / GDPR data export** — download a machine-readable archive of the account's personal data.
- **KVKK / GDPR deletion** — request account erasure. Deletion is queued, confirmed, and executed according to the retention policy; audit records are retained in pseudonymized form as required by law.

### 4.5 SSL / TLS

WADM terminates TLS at its own listener or behind a reverse proxy.

- **Self-signed** — generate a self-signed certificate from the TLS settings panel for lab or internal use. Browsers will warn until the certificate is trusted.
- **Custom certificate** — upload a certificate chain and private key. The key is stored under `WADM_DATA_DIR` with restricted permissions.
- **Let's Encrypt ACME** — enable ACME with `WADM_PUBLIC_URL` set to the public HTTPS hostname. Use `WADM_ACME_STAGING=true` while validating DNS and routing, then switch to production. `WADM_ACME_DIRECTORY_URL` and `WADM_ACME_CA_FILE` support private or test ACME servers. When issuing behind a proxy, ensure port 80 is reachable for HTTP-01 challenges or configure DNS-01 as appropriate.

- **DNS-01 and wildcard certificates** — once Cloudflare is connected (see §4.7), the Let's Encrypt form offers *Use Cloudflare to validate (no open port 80 needed)*; *Advanced → Wildcard certificate* issues `*.example.com` (DNS-01 is mandatory for wildcards). WADM creates a temporary `_acme-challenge` TXT record and removes it afterwards. A wildcard certificate does not cover the bare domain. Renewals reuse the challenge type that worked.

- **Multi-Certificate SNI TLS** — in the **Domain Certificates (SNI)** section of the SSL/TLS page, Admins can issue per-domain `self_signed`, upload `custom_cert`, or queue per-domain `lets_encrypt` (`per_domain: true`, supporting `http-01` and `dns-01`) certificates. `SniCertResolver` serves exact and single-label wildcard matches with live hot-reload (no restart needed), and the renewal daemon renews due Let's Encrypt domain certificates automatically.

After changing the panel's primary HTTPS toggle, **enable HTTPS explicitly in the settings panel and restart the service** (`sudo systemctl restart wadm` or `docker compose restart wadm`) so the TLS listener activates.

### 4.6 App Store

The App Store installs applications as native services or Docker containers. The bundled catalog includes a **Mailserver** and **Webmail** entry; both use the `{{DOMAIN}}` placeholder, which is substituted with the domain you supply at install time (for example `mail.example.com`). After installing the Mailserver, WADM offers *Set up DNS automatically* (needs Cloudflare, §4.7); otherwise review the records yourself and set SPF, DKIM, and DMARC before sending production mail. The Mailserver install needs a dotted mail domain (for example `mail.example.com`). Existing installs can adopt the pinned image and the persisted config volume with `POST /api/apps/mailserver/update-stack`.

### 4.7 One-click DNS (Cloudflare & Hetzner DNS)

1. On the **DNS** page (Admin only), select **Cloudflare** (Zone Read + DNS Edit API token) or **Hetzner DNS** (API token). The token is stored encrypted (`.wadm_dns_key`) and is never shown again; connecting one provider replaces any previously stored provider token.
2. Press *Set up DNS* next to the panel hostname (SSL page) or after a Mailserver install. WADM shows a **preview**: records it will create, records that are already correct, and records that conflict. Nothing is written until you press *Apply*; a conflicting record is only replaced if you tick it.
3. Applying runs as a background job. Press *Revert* to remove what that plan created (records it only updated are restored to their previous values).
4. The verification checklist shows whether each record is visible publicly. Some items stay manual: **reverse DNS (PTR)** is configured at your hosting provider, and **outbound port 25** may be blocked by it.

Only public IPv4/IPv6 addresses are ever published; behind NAT, pass or configure the public address. Records are created unproxied and carry the comment `managed by wadm`.

### 4.8 Reverse Proxy Routing

Manage custom domain and subpath proxy routes directly from the **Reverse Proxy** page in the sidebar (`Operator` read-only, `Admin` create/delete via `/api/proxy/routes`).

When WADM runs behind Nginx or Caddy:

1. Terminate TLS at the proxy and forward to `http://127.0.0.1:8168`.
2. Set `WADM_TRUST_PROXY=true` so WADM honors forwarded headers.
3. Set `WADM_PUBLIC_URL` to the external HTTPS URL.
4. Ensure `WADM_ALLOWED_ORIGINS` and `KORGAN__SERVER__CORS_ALLOWED_ORIGINS` include the external origin.
5. Forward `Host`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`.

Caddy example:

```
wadm.example.com {
    reverse_proxy 127.0.0.1:8168
}
```

Nginx example:

```
location / {
    proxy_pass http://127.0.0.1:8168;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
}
```

### 4.9 Sites (Per-Site PHP & Nginx Runtimes)

The **Sites** page provisions isolated web sites with independent per-site Nginx (`1.24`, `1.26`, `1.27`) and PHP-FPM (`8.1`–`8.4`, `pm = ondemand`) containers:

1. Ensure Docker is running (from the **Docker** page or host service).
2. Create a site with its domain name, runtime kind (`php_nginx` or `static`), Nginx version, PHP version, and optional memory/CPU limits. WADM allocates a localhost upstream port and registers the domain route in `ProxyDatabase`.
3. Switch PHP or Nginx versions independently at any time from the site's **Runtime** dialog; WADM runs the switch as a background job and preserves the site's document root.
4. Edit PHP limits (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `display_errors`) and custom `server` block Nginx directives from the **Config & Logs** dialog; invalid Nginx syntax is rejected by `nginx -t` and rolled back automatically.
5. Use the row shortcuts to configure DNS (`DnsSetupOffer`), open SSL settings, or jump directly to the site's document root in **File Explorer**.

### 4.10 Customizable UI (Edit Mode & Drag-and-Drop)

Every authenticated user can customize their own sidebar navigation and dashboard layout:

1. Click **Edit Layout** in the panel header to enter Edit Mode.
2. Drag and drop sidebar items to reorder them within or across groups, pin favorites to **Pinned**, or hide unused entries (`dashboard` and `settings` stay visible).
3. Drag and drop dashboard cards (including **Sites Overview**) to rearrange or hide/show widgets.
4. Click **Done** to finish or **Reset Layout** to restore defaults; preferences sync automatically to `wadm.db` via `/api/ui/preferences` with a `localStorage` fallback.

---

## 5. Troubleshooting and Operational Notes

**`/metrics` is loopback-only by default.** Unless `WADM_METRICS_PUBLIC=true`, the metrics endpoint answers only on `127.0.0.1`. Scrape it from a sidecar or via the reverse proxy on a loopback path. Setting `WADM_METRICS_PUBLIC=true` exposes metrics on all interfaces; only do so on a network you control.

**Forwarded headers are ignored without `WADM_TRUST_PROXY`.** If client IPs, scheme, or redirect URLs are wrong behind Nginx or Caddy, confirm `WADM_TRUST_PROXY=true` and that the proxy sets `X-Forwarded-For` and `X-Forwarded-Proto`. Never enable this when WADM is directly internet-facing.

**Docker socket permission errors.** A `permission denied` on `/var/run/docker.sock` inside the container means `DOCKER_GID` does not match the host socket group. Recompute with `stat -c '%g' /var/run/docker.sock`, update `DOCKER_GID`, and recreate the container. Confirm `DOCKER_HOST` points at the mounted socket.

**Korgan refuses to start.** Check that `DATABASE_URL` and `REDIS_URL` are both set or both unset. Run `wadm korgan status` to see which dependency is failing.

**Setup endpoint already claimed.** If you cannot reach first-run setup, an administrator already exists. Use `wadm korgan bootstrap` to create another admin, or `wadm korgan user unlock --email <EMAIL>` if an account is locked out.

**Audit integrity alerts.** Run `wadm korgan audit verify` on a schedule. A non-zero exit indicates a broken chain; preserve logs and investigate before rotating any keys.

**Log verbosity.** Raise detail temporarily with `RUST_LOG=info,wadm=debug,korgan=debug`. Revert to `info` afterward to avoid log volume growth.
