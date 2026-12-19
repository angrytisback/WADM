# ADR 0009: Per-Site Runtime Isolation (`SiteRuntimeDriver`) and Per-User UI Layout Preferences

## Status

Accepted (Implemented — Phases 1–4 complete: `ContainerSiteDriver` + `HostFpmSiteDriver` + Customizable UI)

## Context

To position WADM as a free, open-source alternative to paid server management panels (such as ISPmanager), two core capabilities are required:

1. **Per-site web runtime selection:** Operators must be able to host websites where each domain can independently choose and switch its **PHP version** (e.g., 8.1, 8.2, 8.3, 8.4) and **Nginx version** (e.g., 1.24, 1.26, 1.27), wired cleanly to WADM's existing SSL (`src/ssl/`) and DNS (`src/dns/`) modules.
2. **Customizable panel interface (Edit Mode):** Users must be able to enter an edit mode and drag-and-drop reorder navigation entries and dashboard widgets, hide/pin entries, and retain their layout across sessions.

Two runtime architectures were evaluated for per-site PHP and Nginx control:
- **Option A (Containerized per-site stacks):** Per-site Alpine `nginx:<ver>-alpine` + `php:<ver>-fpm-alpine` containers routed through WADM's existing domain reverse proxy (`src/proxy/`).
- **Option B (Host-native Nginx + multi-PHP-FPM pools):** One host `nginx` package on `:80/:443` routing `fastcgi_pass` to per-site `/run/php/phpX.Y-fpm-<site>.sock` pools.

## Decision

1. **Containerized-first via `SiteRuntimeDriver` trait (Option A default).** `src/sites/` defines a runtime-agnostic `SiteRuntimeDriver` trait. The default `ContainerSiteDriver` provisions lightweight Alpine `nginx` + `php-fpm` stacks managed through `src/api/docker.rs` and exposed via `ProxyDatabase` / `proxy_domain_or_static_handler` in `src/proxy/`.
2. **Resource-conscious container defaults.** PHP-FPM inside each site stack defaults to `pm = ondemand` with bounded `pm.max_children`, `pm.process_idle_timeout`, and cgroup memory/CPU limits so idle sites consume minimal RAM and CPU.
3. **Host-native driver deferred cleanly.** Because WADM supports four Linux package ecosystems (`AptDriver`, `DnfDriver`, `PacmanDriver`, `ZypperDriver` in `src/drivers/package.rs`), maintaining third-party PHP repositories (Ondřej, Remi, AUR, OBS) across all distros—and Nginx cannot run multiple versions simultaneously on one host `:80/:443`—Option B is deferred as an optional future `HostFpmSiteDriver` for ultra-low-RAM (512 MB–1 GB) hosts.
4. **Per-user UI layout preferences separated from global `AppConfig`.** Sidebar navigation order/visibility and dashboard widget order/visibility are stored per authenticated user in `wadm.db` via `/api/ui/preferences` (with `localStorage` caching), rather than inside the admin-only `wadm-config.json` (`src/api/config.rs`).

## Consequences

- **Distro independence & true per-site Nginx versions:** Every supported Linux host runs identical Nginx and PHP version combinations without host package conflicts or global Nginx reload blast radius.
- **Reuses existing WADM primitives:** Domain reverse-proxying (`src/proxy/`), async job streaming (`src/jobs/`), SSL issuance (`src/ssl/`), DNS planning (`src/dns/`), RBAC (`src/auth/`), and audit logging (`src/audit/`) integrate without duplicate infrastructure.
- **Modest per-site memory baseline:** Active sites incur container runtime overhead (~50–100 MB), mitigated by Alpine images, `ondemand` PHP-FPM workers, and per-site memory limits; ultra-constrained VPSs can later adopt `HostFpmSiteDriver` behind the same API and UI.
- **Non-admin UX customization:** Viewer, Operator, and Admin users can each customize their own navigation and dashboard layout safely without modifying server-wide configuration.
