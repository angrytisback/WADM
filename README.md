# WADM — Web Administration for Linux

[![CI](https://github.com/angrytisback/WADM/actions/workflows/ci.yml/badge.svg)](https://github.com/angrytisback/WADM/actions/workflows/ci.yml)
[![Security Audit](https://github.com/angrytisback/WADM/actions/workflows/security.yml/badge.svg)](https://github.com/angrytisback/WADM/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/angrytisback/WADM?label=release)](https://github.com/angrytisback/WADM/releases/latest)
[![License](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable%201.94%2B-orange)](https://www.rust-lang.org/)
[![Docker](https://img.shields.io/badge/ghcr.io-angrytisback%2Fwadm-blue)](https://github.com/angrytisback/WADM/pkgs/container/wadm)

WADM is a lightweight, high-performance, single-binary Linux server administration control plane built with Actix-Web 4, Tokio, and React 19. It delivers real-time kernel telemetry, multi-distribution package management, systemd service supervision, Docker container orchestration, a zero-port-exposure application store, an out-of-process plugin host, native TLS/ACME termination, and multi-node cluster federation via reverse WebSocket tunnels.

The platform requires zero external runtimes (no Python, Node.js, or JVM). All telemetry is sourced directly from Linux kernel virtual filesystems (`/proc`, `/sys`) and the Docker Unix domain socket. Typical idle memory footprint remains below 40 MB.

<p align="center">
  <img src="assets/screenshots/dashboard.png" alt="WADM dashboard with live CPU, RAM, swap and network gauges" width="100%">
</p>

<table>
  <tr>
    <td width="50%"><img src="assets/screenshots/appstore.png" alt="App Store with one-click, reverse-proxied applications"><p align="center"><b>App Store</b>: one-click apps behind the internal reverse proxy</p></td>
    <td width="50%"><img src="assets/screenshots/usage.png" alt="System Usage charts for CPU, memory, temperature and network"><p align="center"><b>System Usage</b>: live kernel telemetry</p></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/screenshots/files.png" alt="File Explorer with permissions, upload and trash"><p align="center"><b>File Explorer</b>: browse, upload, edit, restore from trash</p></td>
    <td width="50%"><img src="assets/screenshots/ssl.png" alt="SSL/TLS page with Let's Encrypt, custom and self-signed certificates"><p align="center"><b>SSL / TLS</b>: native Rustls with ACME and SNI certificates</p></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/screenshots/login.png" alt="Sign-in page with mandatory TOTP"><p align="center"><b>Sign-in</b>: password plus mandatory TOTP</p></td>
    <td width="50%" valign="middle"><p align="center"><i>Screenshots: WADM v0.99.0 running from the release container image.</i></p></td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart TD
    Browser["Client Browser\nReact 19 Embedded SPA"]

    subgraph CentralHost["Primary Host / Central Hub"]
        WADM["WADM Server Process\nActix-Web 4 · Tokio · Port :8168 / :443\nEmbedded Static Assets (rust-embed)"]

        subgraph CoreEngines["Core Application Engines"]
            AUTH["RBAC & Auth Engine\nArgon2id · TOTP 2FA · JWT"]
            AUDIT["Persistent Audit Trail\nSQLite WAL (wadm.db)"]
            JOB["Asynchronous Job Runner\nSQLite WAL · SSE Stream"]
            RPROXY["Internal Reverse Proxy Router\nSubpath /apps/ & Subdomain Routing"]
            TLS["Native TLS / ACME Engine\nRustls · Instant-ACME Let's Encrypt"]
            DNS["One-click DNS\nCloudflare · DoH Verify"]
            KORGAN["Korgan IAM Bridge\nAxum 0.8 · EdDSA · Passkeys"]
            PLUGIN["Plugin Supervisor\nUDS JSON-RPC 2.0 Host"]
        end

        subgraph HostDrivers["Linux OS Trait Drivers"]
            PROC["/proc · /sys\nCPU · RAM · Disk · GPU · Network"]
            SYSD["systemctl · journalctl\nService Control & Logs"]
            PKGMGR["Package Drivers\nAPT · DNF · Pacman"]
            UFW["ufw\nFirewall Rule Engine"]
            PTY["portable-pty\nInteractive Shell Bridge"]
            DOCKER["/var/run/docker.sock\nBollard Async Client"]
        end
    end

    subgraph ClusterNodes["Cluster Worker Nodes (Agents)"]
        AGENT1["Node Agent (Host B)\nwadm --agent\nNo Inbound Open Ports"]
        AGENT2["Node Agent (Host C)\nwadm --agent\nNo Inbound Open Ports"]
    end

    subgraph ExternalServices["External Network"]
        ACME["Let's Encrypt CA\nHTTP-01 / DNS-01 ACME"]
        STORE["Remote Plugin / App Store\nHTTPS Manifests & Tarballs"]
    end

    Browser -- "HTTPS / WSS" --> WADM
    WADM --> CoreEngines
    CoreEngines --> HostDrivers

    AGENT1 -- "Outbound Reverse WS Tunnel" --> WADM
    AGENT2 -- "Outbound Reverse WS Tunnel" --> WADM

    WADM -- "Automated Cert Issuance" --> ACME
    WADM -- "Verified Downloads (SHA-256)" --> STORE
```

---

## Feature Matrix

| Capability                          | WADM                            | Cockpit            | Webmin             |
|-------------------------------------|---------------------------------|--------------------|--------------------|
| Runtime Language                    | Rust (Actix-Web 4 & Tokio)      | C + JavaScript     | Perl               |
| Frontend                            | React 19 SPA (Vite 7)          | PatternFly (React) | Bootstrap          |
| External Runtime Dependencies       | None (Self-contained binary)    | Node/Python deps   | Perl modules       |
| Telemetry Engine                    | Direct `/proc` & `/sys`         | PCP / systemd      | System commands    |
| Container Orchestration             | Native async Docker socket      | Podman integration | Plugin-based       |
| App Store Deployment Model          | Zero Port Exposure + Rev Proxy  | Manual config      | Manual config      |
| Extension / Plugin Model            | UDS JSON-RPC 2.0 (Out-of-Proc)  | In-process bridge  | Perl scripts       |
| Multi-Node Cluster Federation       | Reverse WebSocket Tunnels       | SSH bastion / keys | SSH bastion / keys |
| Inbound Ports Required for Agents   | 0 (Outbound tunnel only)        | Requires SSH/Port  | Requires Port      |
| Background Job Runner               | SQLite WAL + SSE Streaming      | None               | Background Cron    |
| Native TLS & Let's Encrypt          | Built-in Rustls + Instant-ACME  | Requires Proxy     | OpenSSL scripts    |
| One-click DNS & DNS-01 certificates | Cloudflare & Hetzner, preview + revert | None        | None               |
| Multi-User RBAC & Audit Trail       | Built-in (Viewer/Op/Admin)      | PAM / OS users     | Webmin ACLs        |
| Cross-Compilation Targets           | x86_64, aarch64                 | Distro packages    | Architecture indep |
| Typical Idle Memory                 | < 40 MB                         | ~80 MB             | ~60 MB             |
| License                             | AGPL-3.0-only                   | LGPL-2.1           | BSD-3-Clause       |

---

## Core Capabilities

### 1. Real-Time Telemetry & Hardware Inspection
- **CPU & Thermal:** Per-core utilization, hardware clock rates, and package temperatures sourced from `sysinfo` and `/sys/class/hwmon`.
- **Memory & Swap:** Physical RAM metrics (Total, Used, Free, Cached, Available) and swap utilization.
- **Network Throughput:** RX/TX throughput (KB/s, MB/s) with a rolling 60-point historical telemetry series.
- **Multi-Vendor GPU Support:** Hardware-native sensors for NVIDIA (`nvidia-smi`), AMD (`/sys/class/drm` and sysfs counters), and Intel (`intel_gpu_top` / sysfs frequency ratios).
- **S.M.A.R.T. Health:** Physical drive telemetry, wear levels, power-on hours, and operational temperatures via `smartctl --scan --json`.

### 2. Zero-Port-Exposure App Store & Internal Reverse Proxy
- **Strict Network Isolation:** Deployed applications (Nextcloud, Jellyfin, Vaultwarden, Pi-hole, WordPress, Nginx Proxy Manager, Portainer) bind strictly to `127.0.0.1:<internal_port>` or private container networks. Public ports (`0.0.0.0:PORT`) are never exposed.
- **Internal Reverse Proxy Router:** Web interfaces are exposed securely through WADM's primary HTTP/HTTPS listener via:
  - Subpath routing: `https://panel.example.com/apps/<app-id>/`
  - Subdomain routing: `https://<app-id>.panel.example.com`
- **Firewall Consent Modal:** Applications requiring non-HTTP network protocols (e.g. DNS UDP/53, WireGuard UDP/51820) require explicit administrator approval via an interactive consent modal before updating UFW firewall rules.
- **Cryptographic Credentials:** Passwords generated via `rand::thread_rng` are stored in `credentials.txt` with mode `0o600`.

### 3. Out-of-Process Plugin Host & Store
- **Fault-Isolated Execution:** Plugins run as independent child processes communicating over Unix Domain Sockets using JSON-RPC 2.0. A plugin failure cannot crash or destabilize the main control plane.
- **Cryptographic Security:** Plugin archives downloaded from remote stores are verified against published SHA-256 digests prior to extraction.
- **Zip-Slip Protection:** Path sanitization strictly rejects archive entries containing `..` or absolute paths.

### 4. Cluster Federation & Headless Node Agents
- **Outbound Reverse WebSocket Tunnels:** Remote worker nodes connect to the central Hub via `/api/cluster/tunnel`. Nodes require zero public inbound ports or firewall forwarding.
- **Central Dispatching:** The central Hub seamlessly routes telemetry requests, container controls, and service operations to remote nodes over the established tunnel.
- **Heartbeat & Liveness Checks:** Automatic 15-second heartbeat ping/pong protocol marks unreachable nodes offline.
- **Headless Agent Mode:** Run WADM on remote nodes with:
  ```bash
  wadm --agent --hub-url ws://hub.example.com:8168/api/cluster/tunnel --token <join-token> --name node-01
  ```

### 5. Asynchronous Job Runner & SSE Streaming
- **Persistent Job State:** Long-running operations (package updates, app deployments, backups) run in background Tokio tasks tracked in SQLite (`wadm.db`) under write-ahead logging (WAL).
- **Live Terminal Streaming:** Real-time log outputs stream to client browsers via Server-Sent Events (`GET /api/jobs/{id}/stream`).

### 6. Native Dual-Stack TLS & Automated ACME Let's Encrypt
- **Rustls Server:** Direct TLS termination without requiring Nginx, Caddy, or Apache.
- **Automated Let's Encrypt:** Automated HTTP-01 challenge completion and background certificate renewal within 30 days of expiration.
- **Self-Signed Fallback:** Automatic generation of ECDSA P-256 self-signed certificates for air-gapped or private network installations.

### 7. Multi-User RBAC & Audit Logging
- **Role Hierarchy:**
  - `Viewer`: Read-only telemetry and health monitoring.
  - `Operator`: Service management, container control, memory flushing, database backups, package operations, and file read/write. **Treat Operator as root-equivalent:** containers, packages and services run with host privileges, so grant it only to administrators you would trust with a root shell. File access is limited by a denylist (credential stores, host keys, WADM's own secrets) and, optionally, by `WADM_FILE_ROOTS`.
  - `Admin`: Full supervisory control, user management, terminal shell access, and plugin administration.
- **Persistent Audit Log:** Every sensitive administrative action is logged to SQLite with timestamps, client IP addresses, usernames, and action statuses.

### 8. Interactive Web Terminal (Web TTY)
- **High-Performance Console:** Terminal emulation via `@xterm/xterm` v6.x and `@xterm/addon-fit`.
- **PTY Lifecycle Management:** Lazy pseudo-terminal allocation via `portable-pty` over WebSocket (`actix-ws`) with bounded output buffering and validated resize bounds (`1..=500` x `1..=200`).
- **Child Process Reaper:** Active process supervision terminates child shells (`SIGKILL` and process reaping) when WebSocket connections disconnect, preventing zombie processes.

### 9. Embedded Korgan IAM & Identity Engine
- **Unified Single-Binary IAM:** Mounts `crates/korgan` (Axum 0.8) in-process at `/api/v1/*` with EdDSA (Ed25519) JWTs, `__Host-access_token` cookies, Passkeys/WebAuthn, TOTP MFA, OAuth2, KVKK/GDPR self-service export/deletion, and a SHA-256 hash-chained audit ledger.
- **Zero-Dependency Default Storage:** Runs against embedded SQLite WAL (`$WADM_DATA_DIR/korgan.db`) and in-memory stores by default, or switches fail-closed to PostgreSQL + Redis when both `DATABASE_URL` and `REDIS_URL` are configured.
- **Admin & CLI Integration:** Managed via `/api/korgan/*` admin endpoints and `wadm korgan {status, bootstrap, audit verify, user unlock}` CLI subcommands.

---

## Installation

### Automated Production Install (Recommended)

Run the production installer script on your Linux host:

```bash
curl -sSL https://raw.githubusercontent.com/angrytisback/WADM/main/scripts/install.sh | sudo bash
```

The installer:
1. Detects host architecture (`x86_64` or `aarch64`).
2. Fetches the latest release archive and extracts the statically-linked `wadm` binary to `/usr/local/bin/wadm`.
3. Creates a dedicated `wadm` system user with no interactive login shell.
4. Creates persistent directories (`/var/lib/wadm`, `/run/wadm`) with secure permissions.
5. Installs `/etc/sudoers.d/wadm` granting least-privilege command access.
6. Installs and enables the hardened `wadm.service` systemd unit.

### Installing a Cluster Node Agent

To deploy a headless cluster node agent that connects back to your central WADM panel:

```bash
curl -sSL https://raw.githubusercontent.com/angrytisback/WADM/main/scripts/install.sh | sudo bash -s -- \
  --agent \
  --hub-url ws://hub.example.com:8168/api/cluster/tunnel \
  --token <join-token> \
  --name worker-fra-01
```

### Docker Deployment

To deploy WADM via Docker:

```bash
docker run -d \
  --name wadm \
  --restart unless-stopped \
  --privileged \
  --pid=host \
  --network=host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /var/lib/wadm:/var/lib/wadm \
  -v /run/systemd:/run/systemd \
  ghcr.io/angrytisback/wadm:latest
```

> **Note:** WADM manages host-level system resources (CPU, RAM, Docker, storage). Running with `--pid=host`, `--network=host`, and mounting the Docker socket allows the containerized binary to inspect host processes and container topologies.

### Configuration (environment variables)

| Variable | Purpose |
|---|---|
| `WADM_PORT` | Panel port (default `8168`). |
| `WADM_DATA_DIR` | Data directory (databases, certificates, `wadm-config.json`). Defaults to `/var/lib/wadm`, otherwise `./data`. |
| `WADM_SETUP_TOKEN` | One-time first-run token (>= 16 chars). If unset, one is generated and logged. |
| `WADM_PUBLIC_URL` | Public base URL (e.g. `https://wadm.example.com`) used to build cluster join commands instead of the request `Host`. |
| `WADM_FILE_ROOTS` | Optional `:`-separated list of absolute directories. When set, Operators can only browse, read and write inside them (symlinks are resolved first); Admins are exempt. A value with no usable directory locks Operators out of the file API. Unset = only the credential/secret denylists apply. |
| `WADM_ALLOW_REGISTRATION` | Set to `1`/`true` to let anyone create an IAM account at `POST /api/v1/auth/register`. **Closed by default**: every Korgan account is mapped to a panel role, so sign-ups are opt-in. Administrators create panel users from the Users page. |
| `WADM_TRUST_PROXY` | Set to `1`/`true` **only** behind a reverse proxy that overwrites `X-Forwarded-For`. Off by default so clients cannot spoof their IP to dodge the login rate limiter or forge audit-log addresses. When on, the right-most entry is used. Behind Docker's default bridge every client appears as the gateway IP, so leave it off unless a trusted proxy sits in front. |
| `DOCKER_GID` | Group id of `/var/run/docker.sock` on the host; `docker-compose.yml` passes it via `group_add` so the non-root panel user can reach Docker. |
| `WADM_ACME_STAGING` | Set to `1` to use the Let's Encrypt staging directory. |
| `WADM_ACME_DIRECTORY_URL` / `WADM_ACME_CA_FILE` | Point ACME at a private CA such as Pebble and trust its root certificate (testing). |
| `WADM_CLOUDFLARE_API_BASE` / `WADM_DOH_BASE` | Override Cloudflare API and DNS-over-HTTPS endpoints (testing). |

Passwords must be at least 12 characters; panel usernames are stored lower-case and are unique case-insensitively. Issuing or uploading a certificate never switches the panel to HTTPS by itself: use **Enable HTTPS** and restart WADM.

### Building from Source

#### Prerequisites
- Rust stable toolchain (1.94 or newer)
- Node.js (v20 LTS or newer) and npm (v10 or newer)
- Linux build dependencies: `build-essential` (or `base-devel`)

#### Compilation
```bash
git clone https://github.com/angrytisback/WADM.git
cd WADM

# 1. Build frontend static assets (required before Rust compile)
cd web && npm ci && npm run build && cd ..

# 2. Compile release binary with embedded assets (SQLX_OFFLINE=true is set in .cargo/config.toml)
cargo build --release -p wadm

# 3. Launch WADM
./target/release/wadm
```

The panel will bind to `0.0.0.0:8168` by default. On first launch, navigate to `http://<server-ip>:8168` to complete initial administrator account creation and 2FA enrollment.

First-time setup is protected by a one-time **setup token** so that nobody who merely reaches the port can claim the panel. WADM prints it to its log at startup and stores it in `<data dir>/.wadm_setup_token` (mode `0600`); the wizard asks for it first. With Docker use `docker logs wadm | grep "Setup token"`. Set `WADM_SETUP_TOKEN` (at least 16 characters) to choose it yourself for automated installs. The file is removed once setup completes.

---

## Security Model

### Authentication & Secrets
- **Password Hashing:** Passwords are verified using Argon2id with cryptographically random salts.
- **Two-Factor Authentication:** TOTP (RFC 6238) enforced across all administrative accounts.
- **Session Tokens:** Dynamically generated 256-bit JWT secret saved to `.wadm_jwt_secret` with mode `0o600`.
- **Brute-Force Protection:** In-memory rate limiter counting only failed logins per (username, IP) pair, plus a wider per-IP ceiling; a successful login resets the counter.

### Filesystem Sandboxing
All file manager and editor endpoints validate paths against strict security guards:
- **Blocked Reads:** `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, SSH private keys, and `.wadm_jwt_secret`.
- **Blocked Writes:** `/proc`, `/sys`, `/dev`, `/boot`, and `/etc/sudoers.d`.
- **Path Traversal Shield:** Canonical path verification rejects any path containing `..` or null-byte characters.

### Privilege Model
The WADM binary runs under a dedicated `wadm` system user. Host operations (service manipulation, firewall updates, process signals, SSD trimming) are delegated through `sudo -n` against an explicit binary whitelist in `/etc/sudoers.d/wadm`. Broad `NOPASSWD: ALL` grants are never used.

---

## API Reference

All WADM control plane routes (except `/api/auth/login`, `/api/auth/logout`, `/api/auth/status`, `/api/auth/setup/init`, `/api/auth/setup/confirm`, `/api/health`, and `/api/cluster/tunnel`) require a valid WADM HS256 JWT or bridged Korgan EdDSA JWT. For the complete endpoint catalog—including all 34 `/api/v1/*` routes (+ 8 operational/docs routes = 42 bridged Korgan routes) and `/api/korgan/*` admin endpoints—see [docs/API_REFERENCE.md](docs/API_REFERENCE.md).

| Method | Endpoint                          | Role Required | Description                                  |
|--------|-----------------------------------|---------------|----------------------------------------------|
| POST   | `/api/auth/login`                 | Public        | Authenticate credentials and TOTP code       |
| GET    | `/api/stats`                      | Viewer        | Real-time system telemetry snapshot          |
| GET    | `/api/processes`                  | Operator      | Running process list                         |
| POST   | `/api/processes/kill`             | Operator      | Send SIGTERM or SIGKILL to a PID             |
| GET    | `/api/services`                   | Viewer        | List systemd unit states                     |
| POST   | `/api/services/{name}`            | Operator      | Manage service lifecycle                     |
| GET    | `/api/docker`                     | Viewer        | List Docker containers and stats             |
| POST   | `/api/docker/{id}`                | Operator      | Start, stop, restart, or remove a container  |
| GET    | `/api/apps`                       | Viewer        | List App Store templates                     |
| GET    | `/api/apps/status`                | Viewer        | List installed app statuses (secret-free)    |
| POST   | `/api/apps/install`               | Operator      | Deploy an App Store container stack          |
| GET    | `/api/apps/{id}/credentials`      | Admin         | Retrieve credentials for a deployed app      |
| POST   | `/api/apps/{id}/uninstall`        | Admin         | Uninstall an application stack and volumes   |
| GET    | `/api/sites`                      | Viewer        | List per-site Nginx + PHP-FPM runtimes       |
| POST   | `/api/sites`                      | Operator      | Provision a new per-site runtime stack       |
| GET    | `/api/ui/preferences`             | Viewer        | Read caller's UI navigation & widget layout  |
| PUT    | `/api/ui/preferences`             | Viewer        | Save caller's UI navigation & widget layout  |
| POST   | `/api/ssl/letsencrypt`            | Admin         | Queue Let's Encrypt (`http-01` or `dns-01`)  |
| POST   | `/api/dns/plans`                  | Admin         | Preview a panel or mail DNS record plan      |
| GET    | `/api/jobs/{id}/stream`           | Operator      | Server-Sent Events stream for background job |
| GET    | `/api/cluster/nodes`              | Viewer        | List federated cluster nodes                 |
| POST   | `/api/cluster/nodes/generate-token` | Admin       | Generate a cluster agent join token          |
| WS     | `/api/cluster/tunnel`             | Node Agent    | Outbound reverse WebSocket agent tunnel      |
| GET    | `/api/plugins`                    | Viewer        | List installed plugins and status            |
| POST   | `/api/plugins/store/{id}/install` | Admin         | Install plugin from store                    |
| GET    | `/api/audit-logs`                 | Operator      | Query persistent audit trail                 |
| GET    | `/api/korgan/status`              | Admin         | Query embedded Korgan IAM runtime status     |
| WS     | `/api/terminal/ws`                | Admin         | Interactive PTY WebSocket shell session      |

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — System overview, RBAC matrix, and security invariants
- [docs/ARCHITECTURE_AND_INTERNALS.md](docs/ARCHITECTURE_AND_INTERNALS.md) — Deep internals, module boundaries, and storage lifecycle
- [docs/USER_AND_INTEGRATION_GUIDE.md](docs/USER_AND_INTEGRATION_GUIDE.md) — Deployment, CLI, environment variables, and IAM/SSL guide
- [docs/API_REFERENCE.md](docs/API_REFERENCE.md) — Complete WADM, Korgan Admin, and Korgan `/api/v1/*` endpoint reference
- [docs/GLOSSARY.md](docs/GLOSSARY.md) — Canonical domain and security terminology
- [docs/adr/](docs/adr/) — Architecture Decision Records (`0001`–`0009`)

---

## Uninstallation

To remove WADM from your server:

```bash
sudo bash scripts/uninstall.sh
```

To completely purge all persistent configuration, databases, SSL certificates, and application data:

```bash
sudo bash scripts/uninstall.sh --purge
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup, coding standards, and testing procedures.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting guidelines and supported version details.

## License

GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE](LICENSE) for the full text.

WADM embeds the [Korgan](crates/korgan) IAM engine, which is under the same license, so the whole workspace is distributed as one AGPL-3.0 work. If you modify WADM and let others interact with it over a network, section 13 of the license requires you to offer them the corresponding source of your modified version. Third-party dependencies keep their own licenses; `deny.toml` restricts them to AGPL-compatible ones.
