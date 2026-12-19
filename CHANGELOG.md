# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.99.0] - 2026-12-19

### Added
- **Per-site web hosting (`Sites`):** create isolated static or Nginx + PHP-FPM (`pm = ondemand`) sites where each domain independently selects and switches its Nginx (`1.24`, `1.26`, `1.27`) and PHP (`8.1`–`8.4`) version, routed automatically through `ProxyDatabase`. Includes `aliases` (`aliases_json`, up to 16 aliases per site), both `ContainerSiteDriver` and host-native `HostFpmSiteDriver` / `AutoSiteDriver` (`WADM_SITES_DRIVER=auto|container|host`), `JobManager` lifecycle jobs (`/api/sites/*`), per-site `php.ini` / `nginx.conf` editor with `nginx -t` validation and automatic rollback, log tailing (`access`, `error`, `php-fpm`), DNS/SSL/FileExplorer shortcuts, and the `Sites Overview` dashboard widget. See [ADR-0009](docs/adr/0009-per-site-runtimes-and-customizable-ui.md).
- **Multi-Certificate SNI TLS & Per-Domain ACME:** hot-reloadable `SniCertResolver` (`ResolvesServerCert`), `ssl_certificates` table, `/api/ssl/certificates` CRUD API, `per_domain: true` support on `POST /api/ssl/letsencrypt`, automatic background renewal for due domain certificates, and **Domain Certificates (SNI)** UI in `SSLManagement`.
- **Reverse Proxy UI:** added the **Reverse Proxy** sidebar page (`ReverseProxy.tsx`) backed by `/api/proxy/routes` (Operator read-only, Admin create/delete).
- **Hetzner DNS Provider:** added `HetznerDnsProvider` alongside Cloudflare, generalized `/api/dns/providers/{provider}` (`cloudflare` | `hetzner`), added `WADM_HETZNER_DNS_API_BASE` test override, and added provider selection in `DnsManagement.tsx`.
- **Customizable UI (Edit Mode):** drag-and-drop reordering for sidebar navigation entries (with pin, hide, and reset controls) and dashboard widgets, persisted per user in `wadm.db` via `/api/ui/preferences` with `localStorage` caching.
- **One-click DNS (Cloudflare):** connect Cloudflare once with an API token (DNS page, Admin only), then preview and apply DNS records for the panel hostname and for the Mailserver app (MX, SPF, DKIM, DMARC, autoconfig, autodiscover, SRV). Plans are stored on the server, shown as a preview, applied and reverted as background jobs, and never overwrite a differing record unless that item is ticked. A verification checklist (DNS-over-HTTPS) follows each plan. See [ADR-0008](docs/adr/0008-dns-core-and-provider-credentials.md).
- **App Store:** after installing the Mailserver, WADM offers to create its DNS records. The Mailserver install now asks for a mail domain, pins `docker-mailserver` to `13.3.1`, persists its config volume (for DKIM keys) and `POST /api/apps/mailserver/update-stack` upgrades existing installs.
- **Let's Encrypt DNS-01 and wildcard certificates:** `POST /api/ssl/letsencrypt` accepts `challenge: "dns-01"`; `*.example.com` needs it. The validation TXT record is created through the connected provider and always removed. Renewals repeat the stored challenge type. Existing certificates keep `http-01`.
- Test-only overrides `WADM_CLOUDFLARE_API_BASE` and `WADM_DOH_BASE`.
- Docker CLI + compose plugin in the runtime image; `DOCKER_GID` / `group_add` support.
- `WADM_PUBLIC_URL`, `WADM_ACME_DIRECTORY_URL`, `WADM_ACME_CA_FILE` environment variables.
- GPU monitor page (power draw), mailserver & webmail app template (with dynamic `{{DOMAIN}}` interpolation and validation).

### Changed
- **License:** relicensed the WADM workspace under `AGPL-3.0-only`, matching the embedded Korgan crate. The previous metadata was inconsistent (`LICENSE` Apache-2.0, `Cargo.toml` MIT, Korgan AGPL-3.0-only).
- Frontend toolchain (CI, release workflow, Docker build stage) now uses Node 24; the web workspace gains Vitest unit tests.
- Setup, user management (including `UserManagement` cleanup), system management and server-status UI strings are now English.

### Fixed
- **Release pipeline:** release binaries build OpenSSL from source (`--features vendored-openssl`), so the `x86_64`/`aarch64` cross builds no longer fail on `openssl-sys` and carry no `libssl` dependency. The multi-arch container image now packages those release binaries (`Dockerfile` target `release`) instead of recompiling Rust under QEMU, and the two matrix jobs no longer race when creating the GitHub Release.
- Agent no longer panics under the current-thread runtime; blocking work uses `spawn_blocking`.
- App Store: failed deployments roll back routes/credentials/directories, ports are reserved under one lock, uninstall supports `force`.
- Package/dependency installs refresh the package index first; cron endpoints use the real crontab with validation and proper errors.
- SSL: generating or uploading a certificate (including Let's Encrypt) no longer enables HTTPS by itself; hostnames are validated.
- Terminal: no reconnect loop on denial, WebSocket subprotocol is echoed, Reconnect button added.
- `wadm-config.json` is stored in the data directory; unknown `/api/*` routes return JSON 404.

### Security
- **File API:** the denylist now covers OpenSSH host private keys, Let's Encrypt and WireGuard keys, `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.gnupg`, `~/.config/gcloud`, `.netrc`/`.git-credentials`/`.pgpass`/`.npmrc`/`.pypirc` and shell/DB history files, for reads and writes by every role.
- **`WADM_FILE_ROOTS`:** optional confinement of Operators to a set of directories (symlinks resolved, Admins exempt, fails closed on an unusable value).
- **Self-registration is closed by default** (`WADM_ALLOW_REGISTRATION=1` to open). Closed registration answers `403` with an RFC 9457 body, and the sign-in page hides *Create Account* (`GET /api/v1/auth/registration-status`). **Upgrade note:** installs that relied on public sign-ups must set the variable.
- Documented that the Operator role is root-equivalent.
- Embedded Korgan IAM v0.26.1 engine (`crates/korgan`, `/api/v1/*`, `/api/korgan/*`, `wadm korgan` CLI, EdDSA JWT bridge, Passkeys/MFA/OAuth2/KVKK UI).
- File API: paths are normalised and checked per component (`//etc/x`, `/./etc/x` no longer bypass the denylist); shell start-up files are write-protected; deleting the data directory or protected files is refused.
- First-run setup requires a one-time setup token (`WADM_SETUP_TOKEN` / `.wadm_setup_token`).
- Login rate limit is keyed by `(username, IP)` and counts only failures; passwords must be at least 12 characters; usernames are lower-case and unique case-insensitively.
- Cluster tunnel upgrades only after the token is validated.
- Added `cargo-deny` (`deny.toml`) and `.cargo/audit.toml` CI security gates, and upgraded yanked lockfile crates (`pin-project-lite`, `sha2`).
- Upgraded `serde_json`, `serde` and `lettre` in `Cargo.lock` to resolve RUSTSEC-2026-0649, -0650, -0659 and -0665 to -0669.

---

## [0.96.0] - 2026-09-23

### Added
- **App Store Templates:** Added official templates for **Nginx Proxy Manager** (ports 8084, 8085, 8443) and **Portainer CE** (ports 9000, 9443).
- **Port Conflict Detection:** Pre-flight TCP port collision checks (`TcpListener::bind`) returning `409 Conflict` before launching containers.
- **App Management Endpoints:**
  - `GET /api/apps/{id}/credentials`: Secure retrieval of generated app passwords stored under `0o600` permissions.
  - `POST /api/apps/{id}/uninstall`: Automated container and volume cleanup (`docker-compose down -v`).
- **Telemetry Settings:** User-configurable metric polling interval (1s High Precision, 2s Default, 5s Resource Saver) in Settings panel.
- **Community Standards:** Added `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, PR template, and GitHub Issue forms.
- **Automated Dependency Updates:** Integrated `.github/dependabot.yml` for Cargo, npm, and GitHub Actions.

### Changed
- **Direct Kernel Routing:** Replaced subshell `ip route` invocation with zero-cost Linux `/proc/net/route` parser, saving 4 spawned subshells every 2 seconds.
- **Log Store Ring Buffer:** Migrated `LogStore` from `Vec<LogEntry>` to `VecDeque<LogEntry>`, eliminating $O(N)$ shift operations in favor of $O(1)$ amortized eviction.
- **Service & Container Caching:** Added 30-second TTL cache for systemd service counts and 10-second TTL cache for container metrics.
- **Package Manager Caching:** Cached package manager detection (`which apt/dnf/pacman`) via `Lazy<ManagerType>`.
- **System Information Sharing:** Reused `sysinfo::System` state from `AppState` rather than re-instantiating on each query; parsed CPU temperature via `/sys/class/thermal/`.
- **Lazy Web Terminal:** Terminal WebSocket and pseudo-terminal (PTY) now connect only when opened in the UI, freeing system resources when idle.
- **CI/CD Quality Gates:** Upgraded GitHub Actions workflow to run `cargo test` and `npm run lint`; modernized release workflow with `softprops/action-gh-release@v2`.

### Fixed
- **Authentication Resilience:** Removed fatal `panic!` on corrupted authentication store; gracefully falls back to setup/recovery mode.
- **Rate Limiter Memory Leak:** Implemented periodic eviction of expired IP entries in `LoginRateLimiter`.
- **Terminal Crash Prevention:** Removed `.expect(...)` panics from PTY allocation, child process spawn, and I/O streams in `terminal.rs`.
- **Formatting & Lints:** Resolved all Clippy warnings and rustfmt alignment issues.
