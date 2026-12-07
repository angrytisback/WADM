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
    build: .
    ports:
      - "8168:8168"
    environment:
      WADM_PORT: "8168"
      WADM_DATA_DIR: /data
      WADM_PUBLIC_URL: "https://wadm.example.com"
      DOCKER_GID: "${DOCKER_GID:-999}"
    volumes:
      - wadm-data:/data
      - /var/run/docker.sock:/var/run/docker.sock
volumes:
  wadm-data:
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
  --hub-url https://wadm-hub.example.com \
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
| `WADM_SETUP_TOKEN` | *(unset)* | One-time token required to claim the first administrator account during first-run setup. If unset, setup is open on first boot only. |
| `WADM_PUBLIC_URL` | *(unset)* | Canonical external URL of the hub (e.g. `https://wadm.example.com`). Used for cookie scope, redirects, and ACME. |
| `WADM_TRUST_PROXY` | `false` | When `true`, honor `X-Forwarded-For` / `X-Forwarded-Proto` from a trusted reverse proxy. |
| `WADM_SECURE_COOKIE` | `true` when `WADM_PUBLIC_URL` is HTTPS | Force the `Secure` flag on session cookies. |
| `WADM_ALLOWED_ORIGINS` | *(unset)* | Comma-separated CORS allowlist for the WADM API (e.g. `https://wadm.example.com,https://apps.example.com`). |
| `WADM_METRICS_PUBLIC` | `false` | When `false`, `/metrics` is restricted to loopback. When `true`, it is exposed on all interfaces (see §5). |
| `WADM_PLUGINS_DIR` | `$WADM_DATA_DIR/plugins` | Directory containing installed plugins. |
| `WADM_SOCKETS_DIR` | `$WADM_DATA_DIR/sockets` | Directory for Unix domain sockets used for internal IPC. |
| `WADM_PLUGIN_CATALOG_URL` | *(unset)* | Remote catalog URL for the App Store. If unset, only the bundled catalog is available. |
| `WADM_ACME_STAGING` | `false` | Use the ACME staging directory (for testing without rate limits). |
| `WADM_ACME_DIRECTORY_URL` | *(unset)* | Override the ACME directory endpoint (e.g. for a private CA or Pebble). |
| `WADM_ACME_CA_FILE` | *(unset)* | Path to a CA bundle used to verify the ACME directory server's TLS certificate. |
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

On first boot, WADM serves a setup flow. If `WADM_SETUP_TOKEN` is set, the operator must supply it to claim the administrator account. After the first admin exists, the setup endpoint is permanently disabled. Set `WADM_SETUP_TOKEN` to a high-entropy value in any environment reachable from an untrusted network.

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

After changing any TLS setting, **enable HTTPS explicitly in the settings panel and restart the service** (`sudo systemctl restart wadm` or `docker compose restart wadm`) so the new listener configuration takes effect.

### 4.6 App Store

The App Store installs applications as native services or Docker containers. The bundled catalog includes a **Mailserver** and **Webmail** entry; both use the `{{DOMAIN}}` placeholder, which is substituted with the domain you supply at install time (for example `mail.example.com`). Review generated DNS records after installation and set SPF, DKIM, and DMARC before sending production mail.

### 4.7 Reverse Proxy Routing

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

---

## 5. Troubleshooting and Operational Notes

**`/metrics` is loopback-only by default.** Unless `WADM_METRICS_PUBLIC=true`, the metrics endpoint answers only on `127.0.0.1`. Scrape it from a sidecar or via the reverse proxy on a loopback path. Setting `WADM_METRICS_PUBLIC=true` exposes metrics on all interfaces; only do so on a network you control.

**Forwarded headers are ignored without `WADM_TRUST_PROXY`.** If client IPs, scheme, or redirect URLs are wrong behind Nginx or Caddy, confirm `WADM_TRUST_PROXY=true` and that the proxy sets `X-Forwarded-For` and `X-Forwarded-Proto`. Never enable this when WADM is directly internet-facing.

**Docker socket permission errors.** A `permission denied` on `/var/run/docker.sock` inside the container means `DOCKER_GID` does not match the host socket group. Recompute with `stat -c '%g' /var/run/docker.sock`, update `DOCKER_GID`, and recreate the container. Confirm `DOCKER_HOST` points at the mounted socket.

**Korgan refuses to start.** Check that `DATABASE_URL` and `REDIS_URL` are both set or both unset. Run `wadm korgan status` to see which dependency is failing.

**Setup endpoint already claimed.** If you cannot reach first-run setup, an administrator already exists. Use `wadm korgan bootstrap` to create another admin, or `wadm korgan user unlock --email <EMAIL>` if an account is locked out.

**Audit integrity alerts.** Run `wadm korgan audit verify` on a schedule. A non-zero exit indicates a broken chain; preserve logs and investigate before rotating any keys.

**Log verbosity.** Raise detail temporarily with `RUST_LOG=info,wadm=debug,korgan=debug`. Revert to `info` afterward to avoid log volume growth.# WADM User & Integration Guide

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
    build: .
    ports:
      - "8168:8168"
    environment:
      WADM_PORT: "8168"
      WADM_DATA_DIR: /data
      WADM_PUBLIC_URL: "https://wadm.example.com"
      DOCKER_GID: "${DOCKER_GID:-999}"
    volumes:
      - wadm-data:/data
      - /var/run/docker.sock:/var/run/docker.sock
volumes:
  wadm-data:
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
  --hub-url https://wadm-hub.example.com \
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
| `WADM_SETUP_TOKEN` | *(unset)* | One-time token required to claim the first administrator account during first-run setup. If unset, setup is open on first boot only. |
| `WADM_PUBLIC_URL` | *(unset)* | Canonical external URL of the hub (e.g. `https://wadm.example.com`). Used for cookie scope, redirects, and ACME. |
| `WADM_TRUST_PROXY` | `false` | When `true`, honor `X-Forwarded-For` / `X-Forwarded-Proto` from a trusted reverse proxy. |
| `WADM_SECURE_COOKIE` | `true` when `WADM_PUBLIC_URL` is HTTPS | Force the `Secure` flag on session cookies. |
| `WADM_ALLOWED_ORIGINS` | *(unset)* | Comma-separated CORS allowlist for the WADM API (e.g. `https://wadm.example.com,https://apps.example.com`). |
| `WADM_METRICS_PUBLIC` | `false` | When `false`, `/metrics` is restricted to loopback. When `true`, it is exposed on all interfaces (see §5). |
| `WADM_PLUGINS_DIR` | `$WADM_DATA_DIR/plugins` | Directory containing installed plugins. |
| `WADM_SOCKETS_DIR` | `$WADM_DATA_DIR/sockets` | Directory for Unix domain sockets used for internal IPC. |
| `WADM_PLUGIN_CATALOG_URL` | *(unset)* | Remote catalog URL for the App Store. If unset, only the bundled catalog is available. |
| `WADM_ACME_STAGING` | `false` | Use the ACME staging directory (for testing without rate limits). |
| `WADM_ACME_DIRECTORY_URL` | *(unset)* | Override the ACME directory endpoint (e.g. for a private CA or Pebble). |
| `WADM_ACME_CA_FILE` | *(unset)* | Path to a CA bundle used to verify the ACME directory server's TLS certificate. |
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

On first boot, WADM serves a setup flow. If `WADM_SETUP_TOKEN` is set, the operator must supply it to claim the administrator account. After the first admin exists, the setup endpoint is permanently disabled. Set `WADM_SETUP_TOKEN` to a high-entropy value in any environment reachable from an untrusted network.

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

After changing any TLS setting, **enable HTTPS explicitly in the settings panel and restart the service** (`sudo systemctl restart wadm` or `docker compose restart wadm`) so the new listener configuration takes effect.

### 4.6 App Store

The App Store installs applications as native services or Docker containers. The bundled catalog includes a **Mailserver** and **Webmail** entry; both use the `{{DOMAIN}}` placeholder, which is substituted with the domain you supply at install time (for example `mail.example.com`). Review generated DNS records after installation and set SPF, DKIM, and DMARC before sending production mail.

### 4.7 Reverse Proxy Routing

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

---

## 5. Troubleshooting and Operational Notes

**`/metrics` is loopback-only by default.** Unless `WADM_METRICS_PUBLIC=true`, the metrics endpoint answers only on `127.0.0.1`. Scrape it from a sidecar or via the reverse proxy on a loopback path. Setting `WADM_METRICS_PUBLIC=true` exposes metrics on all interfaces; only do so on a network you control.

**Forwarded headers are ignored without `WADM_TRUST_PROXY`.** If client IPs, scheme, or redirect URLs are wrong behind Nginx or Caddy, confirm `WADM_TRUST_PROXY=true` and that the proxy sets `X-Forwarded-For` and `X-Forwarded-Proto`. Never enable this when WADM is directly internet-facing.

**Docker socket permission errors.** A `permission denied` on `/var/run/docker.sock` inside the container means `DOCKER_GID` does not match the host socket group. Recompute with `stat -c '%g' /var/run/docker.sock`, update `DOCKER_GID`, and recreate the container. Confirm `DOCKER_HOST` points at the mounted socket.

**Korgan refuses to start.** Check that `DATABASE_URL` and `REDIS_URL` are both set or both unset. Run `wadm korgan status` to see which dependency is failing.

**Setup endpoint already claimed.** If you cannot reach first-run setup, an administrator already exists. Use `wadm korgan bootstrap` to create another admin, or `wadm korgan user unlock --email <EMAIL>` if an account is locked out.

**Audit integrity alerts.** Run `wadm korgan audit verify` on a schedule. A non-zero exit indicates a broken chain; preserve logs and investigate before rotating any keys.

**Log verbosity.** Raise detail temporarily with `RUST_LOG=info,wadm=debug,korgan=debug`. Revert to `info` afterward to avoid log volume growth.
