# Customizable UI & Per-Site PHP/Nginx Runtimes — Design Specification

Status: Proposed (Decision locked; ready for phased implementation) · Date: 2026-12-17

---

## 1. Intent & Product Vision

WADM is an open-source, completely free Linux server administration panel. To compete directly with paid commercial panels (such as ISPmanager) without licensing fees, WADM needs two high-impact capabilities that users expect from modern hosting panels:

1. **Per-Site Web Hosting & Runtime Control:** Create and manage websites/domains where each site independently selects its **PHP version** and **Nginx version**, configures document roots, tunes `php.ini` / `nginx.conf` overrides, and connects 1-click SSL (`src/ssl/`) and DNS (`src/dns/`).
2. **Customizable Drag-and-Drop Interface ("Edit Mode"):** Let users enter an Edit Mode to rearrange sidebar navigation entries and dashboard cards via drag-and-drop, pin favorites, hide unused items, and reset to defaults—persisting per user across browsers and devices.

### Guiding Principles

- **Zero license cost, zero feature paywalls:** All site, runtime, SSL, DNS, and UI customization features ship in the core free binary.
- **User simplicity first:** Switching a site's PHP or Nginx version or reordering panel entries should be a single obvious action in the UI—never requiring manual CLI config editing.
- **Resource-conscious isolation:** Sites must be isolated so one broken config cannot take down unrelated sites or the panel, while keeping idle RAM/CPU footprint tight for modest VPSs.
- **Incremental, verifiable delivery:** Each phase ships independently and passes WADM's existing verification gates (`cargo fmt`, `cargo clippy`, `cargo test`, `tsc -b`, `npm run lint`, `npm test`, `npm run build`).

---

## 2. Current Baseline & Gap Analysis

| Area | Current State in Codebase | Gap |
|---|---|---|
| **Web Apps & Proxy** | Docker Compose App Store ([`src/api/apps.rs`](../../../src/api/apps.rs), [`src/apps/manifest.rs`](../../../src/apps/manifest.rs)) routed via [`ProxyDatabase`](../../../src/proxy/db.rs) and [`proxy_domain_or_static_handler`](../../../src/proxy/mod.rs). | No first-class `Sites / Vhosts` entity, no PHP-FPM runtime orchestration, and no per-site Nginx version selector. |
| **Packages & Services** | Multi-distro package traits (`AptDriver`, `DnfDriver`, `PacmanDriver`, `ZypperDriver` in [`src/drivers/package.rs`](../../../src/drivers/package.rs)) and `systemctl` wrapper ([`src/api/services.rs`](../../../src/api/services.rs)); external `wadm-nginx` stub in [`src/plugins/store.rs`](../../../src/plugins/store.rs). | No built-in web server / PHP version manager. |
| **DNS & SSL/TLS** | Native DNS planner + Cloudflare ([`src/dns/mod.rs`](../../../src/dns/mod.rs)) and Rustls/ACME TLS ([`src/ssl/mod.rs`](../../../src/ssl/mod.rs)). | Present and ready to hook into per-site provisioning. |
| **Navigation & Dashboard UI** | Static `NAV_ITEMS` array and hardcoded sidebar groups (`MAIN`, `RESOURCES`, `TOOLS`, `KORGAN IAM`, `ACCOUNT`, `EXTENSIONS`) in [`web/src/App.tsx`](../../../web/src/App.tsx); static `.dashboard-grid` cards in [`web/src/components/Dashboard.tsx`](../../../web/src/components/Dashboard.tsx); no DnD library in [`web/package.json`](../../../web/package.json). | No Edit Mode, no drag-and-drop reordering, no hide/pin controls, and no per-user UI persistence. |
| **Panel Config** | [`src/api/config.rs`](../../../src/api/config.rs) (`wadm-config.json`) stores only global `developer_mode` (Admin-only). | Unsuitable for per-user layout preferences across Viewer/Operator/Admin roles. |

---

## 3. Architectural Trade-Off Evaluation (Per-Site Runtimes)

Two approaches were evaluated for delivering per-site PHP and Nginx version selection:

### Option A — Containerized Per-Site Stacks Behind WADM Edge Proxy (Chosen Primary)

- **How it works:** WADM's reverse proxy ([`src/proxy/mod.rs`](../../../src/proxy/mod.rs), [`src/proxy/service.rs`](../../../src/proxy/service.rs)) terminates HTTP/HTTPS (with TLS from `src/ssl/`) and routes by `Host` header (`ProxyDatabase::get_route_by_domain`) to per-site localhost ports backed by isolated Alpine containers (`nginx:<ver>-alpine` + `php:<ver>-fpm-alpine`).
- **Pros:**
  - **True per-site Nginx *and* PHP versions:** Two sites on the same server can simultaneously run `Nginx 1.24 + PHP 8.1` and `Nginx 1.27 + PHP 8.4`.
  - **Distro-agnostic:** Works identically across Debian, Ubuntu, Fedora/RHEL, Arch, and openSUSE without managing Ondřej/Remi/AUR/OBS third-party PHP repositories in `src/drivers/package.rs`.
  - **Strong fault & resource isolation:** Per-site cgroup RAM/CPU limits and filesystem mounts; a bad `nginx.conf` in Site A cannot break Site B or the panel.
  - **Direct reuse:** Leverages existing Docker orchestration (`docker_command` in [`src/api/docker.rs`](../../../src/api/docker.rs)) and `ProxyDatabase`.
- **Mitigating the RAM trade-off:**
  - Use minimal `alpine` images (`nginx:*-alpine`, `php:*-fpm-alpine`).
  - Generate `php-fpm` pool config with `pm = ondemand`, `pm.process_idle_timeout = 10s`, and configurable `pm.max_children` so idle sites keep near-zero worker RAM/CPU.
  - Apply default container memory/CPU caps and support optional static-only mode (Nginx container without PHP-FPM) for static/SPA sites.

### Option B — Host-Native Nginx + Multi-PHP-FPM Pools (Deferred Future Driver)

- **How it works:** One host `nginx` binary owns `:80/:443` and writes `/etc/nginx/sites-enabled/*.conf` pointing `fastcgi_pass` to `/run/php/phpX.Y-fpm-<site>.sock`.
- **Pros:** Lowest raw RAM overhead (~15–30 MB per active pool) on ultra-small VPSs (512 MB–1 GB).
- **Cons:** Cannot run different Nginx versions per site on one host; fragile third-party package repos across 4 package managers; global Nginx reload risk; `:80/:443` port contention with `wadm`.

### Decision: Abstraction-First (`SiteRuntimeDriver`)

Define a `SiteRuntimeDriver` trait in `src/sites/` so the Sites API, database schema, SSL/DNS wiring, and React UI are completely decoupled from the runtime backend:
- **Primary implementation:** `ContainerSiteDriver` (Option A) ships first.
- **Future optional implementation:** `HostFpmSiteDriver` (Option B, PHP-only version switching) can be added later for ultra-constrained hosts without breaking API or UI contracts.

---

## 4. Component Design

### 4.1 Part 1 — Customizable Drag-and-Drop UI ("Edit Mode")

#### Capabilities
1. **Edit Mode Toggle:** A clear **"Edit Layout"** / **"Done"** button in the header/sidebar (`App.tsx`) and Dashboard (`Dashboard.tsx`), plus a **"Reset to Default"** action.
2. **Sidebar Entry Customization (`web/src/App.tsx`):**
   - Drag-and-drop reorder entries within or across groups (`MAIN`, `RESOURCES`, `TOOLS`, `KORGAN IAM`, `ACCOUNT`, `EXTENSIONS`).
   - Pin frequently used entries to a top **Pinned / Favorites** group.
   - Toggle visibility (hide rarely used entries; core `dashboard` and `settings` remain protected from hiding so users cannot lock themselves out).
   - Respect RBAC visibility (`adminOnly`, `operatorOnly`, `privileged`) and dynamic entries (running `plugin-<id>` tabs, GPU monitor).
3. **Dashboard Widget Customization (`web/src/components/Dashboard.tsx`):**
   - Represent dashboard blocks (`system-load`, `docker-containers`, `package-updates`, and upcoming `sites-overview`) as registry-driven widget cards.
   - Drag-and-drop reorder cards in Edit Mode, toggle card visibility, and support column span (`full` vs `compact`) where appropriate.
4. **Drag-and-Drop Mechanism:**
   - Install `@dnd-kit/core` + `@dnd-kit/sortable` + `@dnd-kit/utilities` (accessible keyboard + pointer + touch sorting, clean React 19 compatibility) **or** zero-dependency Pointer Events sortable wrapper. (`@dnd-kit` is preferred for smooth animations, keyboard accessibility, and mobile touch support; verify React 19 peer compatibility during Phase 1).

#### Persistence Architecture
- **Database (`wadm.db`):** New `ui_preferences` table keyed by `(auth_provider, user_key)` (supporting both WADM native users via `AuthenticatedUser.username` and Korgan IAM users):
  - `user_key TEXT PRIMARY KEY`
  - `layout_json TEXT NOT NULL`
  - `updated_at TEXT NOT NULL`
- **API Endpoints (`src/api/ui.rs`, registered in `src/api/mod.rs`):**
  - `GET /api/ui/preferences` — Returns current user's saved layout JSON (or `200` with default/null schema if not yet customized). Accessible to **any authenticated user** (Viewer, Operator, Admin).
  - `PUT /api/ui/preferences` — Validates structure/size limit (e.g., max 32 KB JSON, allowlisted widget/nav IDs), saves to `wadm.db`, returns persisted object.
  - `DELETE /api/ui/preferences` — Resets layout to server defaults.
- **Client State (`web/src/context/LayoutContext.tsx`):**
  - Hydrates immediately from `localStorage` (`wadm:ui_layout:<user>`) to avoid layout flicker, then reconciles with `GET /api/ui/preferences`.
  - Unknown/newly added nav items or widgets in future WADM releases are automatically appended rather than dropped.

---

### 4.2 Part 2 — Sites / Vhosts & Per-Site PHP/Nginx Runtimes

#### High-Level Topology

```text
Internet (:80 / :443)
   │
   ▼
WADM Edge Server (src/main.rs + src/ssl/ + src/proxy/)
   │  Host-header lookup via ProxyDatabase (get_route_by_domain)
   ├──────────────────────────────────────┐
   ▼                                      ▼
Site A (127.0.0.1:<portA>)             Site B (127.0.0.1:<portB>)
  ├── nginx:1.26-alpine                  ├── nginx:1.24-alpine
  └── php:8.3-fpm-alpine (pm=ondemand)   └── php:8.1-fpm-alpine (pm=ondemand)
  └── Docroot: $WADM_SITES_DIR/site-a    └── Docroot: $WADM_SITES_DIR/site-b
```

#### Backend Modules (`src/sites/`)
- `src/sites/mod.rs` — Domain models (`Site`, `RuntimeType`, `PhpVersion`, `NginxVersion`, `SiteStatus`, `SiteResources`, `SiteRuntimeDriver` trait, `SiteError`).
- `src/sites/db.rs` — `SitesDatabase` (SQLite WAL in `wadm.db`):
  - `sites` table: `id`, `domain` (unique, normalized lowercase punycode), `aliases_json`, `docroot`, `runtime_kind` (`static` | `php_nginx`), `nginx_version`, `php_version` (nullable for static), `local_port`, `memory_limit_mb`, `cpu_quota`, `ssl_enabled`, `status` (`creating` | `running` | `stopped` | `updating` | `error`), `created_at`, `updated_at`.
- `src/sites/catalog.rs` — Curated supported runtime versions (e.g. Nginx `1.24`, `1.26`, `1.27`; PHP `8.1`, `8.2`, `8.3`, `8.4`, or `none` for static sites), validated against an explicit allowlist so arbitrary Docker image injection is impossible.
- `src/sites/templates.rs` — Safe config generators for per-site `nginx.conf` (FastCGI params, security headers, static caching, custom location snippets) and `php-fpm` / `php.ini` (`pm = ondemand`, `upload_max_filesize`, `memory_limit`, `max_execution_time`, `opcache` defaults).
- `src/sites/container_driver.rs` — `ContainerSiteDriver` implementing `SiteRuntimeDriver`:
  - Allocates a free localhost port (reusing the port-allocation pattern in `src/api/apps.rs`).
  - Generates site compose/container layout under `$WADM_DATA_DIR/sites/<site-id>/` (`public/`, `conf/nginx.conf`, `conf/php.ini`, `conf/fpm-pool.conf`, `logs/`, `docker-compose.yml`).
  - Runs container lifecycle (`create`, `start`, `stop`, `restart`, `switch_runtime`, `remove`) asynchronously via `JobManager` (`src/jobs/mod.rs`) so the UI streams live pull/build/start progress.
  - Registers/updates the domain route in `ProxyDatabase` (`src/proxy/db.rs`).
  - Supports **zero-surprise version switching**: pre-pulls target `nginx:<ver>-alpine` / `php:<ver>-fpm-alpine` image, validates config (`nginx -t` / `php-fpm -t`), swaps containers, and rolls back on health check failure.
- `src/api/sites.rs` — REST endpoints wired into `src/api/mod.rs`:
  - `GET /api/sites/runtimes` — Supported Nginx & PHP version catalog + Docker availability check.
  - `GET /api/sites` — List sites with live container status & proxy binding.
  - `POST /api/sites` — Create site (validates domain, allocates port, runs `JobManager` job).
  - `GET /api/sites/{id}` — Inspect site details, ports, SSL/DNS status, and resource limits.
  - `PATCH /api/sites/{id}/runtime` — Change PHP version, Nginx version, or resource limits (runs `JobManager` job).
  - `POST /api/sites/{id}/{start|stop|restart}` — Lifecycle controls.
  - `GET /api/sites/{id}/config` & `PUT /api/sites/{id}/config` — Read/update safe `php.ini` overrides and `nginx` vhost settings (validated with `nginx -t` before reload).
  - `GET /api/sites/{id}/logs` — Tail Nginx access/error and PHP-FPM logs.
  - `DELETE /api/sites/{id}` — Remove container stack, clean `ProxyDatabase` route, and optionally preserve or delete docroot files.

#### Security, RBAC & Audit Invariants
- **RBAC:**
  - `Viewer`: read-only (`GET /api/sites`, `GET /api/sites/runtimes`).
  - `Operator` / `Admin`: create/manage sites, switch PHP/Nginx versions, edit runtime settings (SSL/DNS actions remain `Admin`-only consistent with `ARCHITECTURE.md` §4.2).
- **Input & Path Safety:**
  - Strict domain validation (IDNA punycode normalization, no whitespace, no shell metacharacters, no path traversal).
  - Runtime versions checked against hardcoded/curated catalog allowlist (`is_allowed_nginx_version`, `is_allowed_php_version`)—no raw image tags from user input.
  - Docroots confined inside `$WADM_DATA_DIR/sites/<site-id>/public` (or validated path boundaries); no arbitrary host bind mounts from untrusted inputs.
  - All mutations audited via `AuditLogger` (`SITE_CREATE`, `SITE_RUNTIME_UPDATE`, `SITE_CONFIG_UPDATE`, `SITE_ACTION`, `SITE_DELETE`).

#### Frontend (`web/src/components/Sites.tsx` + Sidebar Integration)
- New **"Sites / Web"** module in `NAV_ITEMS`:
  - **Sites Table / Cards:** Domain, status badge, active **Nginx vX.Y** & **PHP vX.Y** pills, SSL status, quick open link, Start/Stop/Restart/Delete actions.
  - **Create Site Modal:** Domain, runtime preset (`Nginx + PHP` or `Static`), Nginx version picker, PHP version picker, optional resource limits, optional 1-click DNS & SSL triggers (`DnsSetupOffer` / SSL flow).
  - **Site Detail Drawer / View:**
    - **Runtime Switcher:** Instant dropdowns for PHP version and Nginx version with live `JobProgressModal` feedback.
    - **PHP & Nginx Settings:** Form controls for common PHP directives (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, extensions) + advanced `nginx.conf` / `php.ini` editor with syntax check before apply.
    - **Quick Links:** Open site docroot directly in `FileExplorer`, inspect logs, or trigger SSL/DNS setup.
  - **Dashboard Widget (`sites-overview`):** Optional summary card showing active/total sites and quick link to `Sites`.

---

## 5. Phased Rollout Summary

| Phase | Scope | Key Outcome |
|---|---|---|
| **Phase 1** | **Customizable Drag-and-Drop UI** | Edit Mode, drag-and-drop sidebar entries & dashboard widgets, hide/pin/reset, `/api/ui/preferences` persisted in `wadm.db`. |
| **Phase 2** | **Core Sites Module + Per-Site PHP & Nginx Switching** | `src/sites/` (`SiteRuntimeDriver`, `ContainerSiteDriver`, `SitesDatabase`), `/api/sites/*`, `ProxyDatabase` domain routing, and `Sites.tsx` UI. |
| **Phase 3** | **Config Tuning, Logs, SSL/DNS Integration & Resource Caps** | `php.ini` / `nginx.conf` safe editor with `nginx -t` validation, log viewer, 1-click SSL/DNS hooks, container cgroup caps, and `sites-overview` dashboard widget. |
| **Phase 4 (Future)** | **Host-Native Driver (`HostFpmSiteDriver`)** | Optional Option B backend for ultra-low-RAM (512 MB–1 GB) servers. |
