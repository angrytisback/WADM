# Customizable UI & Per-Site PHP/Nginx Runtimes — Implementation Plan

**Goal:** Transform WADM into a competitive, completely free alternative to paid server panels (such as ISPmanager) by delivering (1) an Edit Mode with drag-and-drop customization for navigation entries and dashboard cards, and (2) a first-class Sites module with independent per-site PHP and Nginx version switching.

**Spec:** [`docs/superpowers/specs/2026-12-17-customizable-ui-and-per-site-runtimes-design.md`](../specs/2026-12-17-customizable-ui-and-per-site-runtimes-design.md)  
**ADR:** [`docs/adr/0009-per-site-runtimes-and-customizable-ui.md`](../../adr/0009-per-site-runtimes-and-customizable-ui.md)

---

## Global Engineering & Verification Constraints

- **Verification gates before every local commit:**
  1. `cargo fmt --all -- --check`
  2. `SQLX_OFFLINE=true cargo clippy --workspace --all-targets -- -D warnings`
  3. `SQLX_OFFLINE=true cargo test --workspace --all-targets`
  4. `cd web && npx tsc -b && npm run lint && npm test && npm run build`
- **Local git workflow only:** No remote `git push`; all commits stay local.
- **Security invariants:**
  - Every `/api/sites/*` mutation uses `AuthenticatedUser` role checks (`Operator`/`Admin`) and writes `AuditLogger` entries.
  - Domain names are IDNA-normalized and strictly validated; runtime versions must match curated allowlists (`nginx` / `php` versions); no raw shell interpolation.
  - `/api/ui/preferences` is scoped strictly to the authenticated user identity and size-bounded.

---

## Phase 1 — Customizable Drag-and-Drop UI ("Edit Mode")

**Objective:** Allow users to enter Edit Mode, drag-and-drop reorder sidebar entries and dashboard widgets, pin/hide items, reset to defaults, and persist preferences per user in `wadm.db`.

### Task 1.1: Backend UI Preferences Store & Endpoints (`src/api/ui.rs`)
- **Files:**
  - Create: `src/api/ui.rs`
  - Modify: `src/api/mod.rs`, `src/main.rs`
- **Scope:**
  - [ ] Add `UiPreferencesDatabase` (in `wadm.db` alongside `UserDatabase` / `ProxyDatabase`, using SQLite WAL + `busy_timeout = 5000`).
  - [ ] Schema: `ui_preferences (user_key TEXT PRIMARY KEY, layout_json TEXT NOT NULL, updated_at TEXT NOT NULL)`.
  - [ ] Define validated DTO (`UiLayoutPreferences`: `sidebar_order`, `sidebar_groups`, `pinned_ids`, `hidden_nav_ids`, `dashboard_widgets`, `hidden_widget_ids`).
  - [ ] Enforce payload size limit (e.g., 32 KB) and safe string/ID validation.
  - [ ] Implement `GET /api/ui/preferences`, `PUT /api/ui/preferences`, `DELETE /api/ui/preferences` for any authenticated user.
  - [ ] Add unit & integration tests (round-trip save/load/delete, user isolation, oversized payload rejection, unauthenticated `401`).

### Task 1.2: Frontend `LayoutContext` & Drag-and-Drop Primitives
- **Files:**
  - Modify: `web/package.json` (if adding `@dnd-kit/core`, `@dnd-kit/sortable`, `@dnd-kit/utilities`)
  - Create: `web/src/context/LayoutContext.tsx`
  - Create: `web/src/components/SortableItem.tsx` (reusable drag handle + accessible sortable wrapper)
- **Scope:**
  - [ ] Define default layout registry for sidebar items and dashboard widgets.
  - [ ] Merge persisted layout with defaults safely so newly introduced WADM tabs/widgets automatically appear without breaking saved layouts.
  - [ ] Hydrate from `localStorage` (`wadm:ui_layout:<user>`) immediately, sync via `GET/PUT/DELETE /api/ui/preferences` with debounced saves and toast error fallback.
  - [ ] Expose `editMode`, `setEditMode`, `moveNavItem`, `togglePinNavItem`, `toggleHideNavItem`, `moveWidget`, `toggleHideWidget`, `resetLayout`.
  - [ ] Add Vitest unit tests covering merge logic, protected items (`dashboard`, `settings`), and reset behavior.

### Task 1.3: Wire Edit Mode into Sidebar (`web/src/App.tsx`) & Dashboard (`web/src/components/Dashboard.tsx`)
- **Files:**
  - Modify: `web/src/App.tsx`, `web/src/components/Dashboard.tsx`, `web/src/App.css` / `web/src/index.css`
- **Scope:**
  - [ ] Add **"Edit Layout" / "Done"** and **"Reset Layout"** controls in the UI header/sidebar.
  - [ ] In Edit Mode, render drag handles, subtle dashed drop-zone outlines, pin/hide toggles on sidebar items, and allow reordering across/within sections.
  - [ ] Refactor `Dashboard.tsx` cards (`system-load`, `docker-containers`, `package-updates`, etc.) into a widget map rendered in `LayoutContext` order with drag-and-drop reordering and show/hide controls in Edit Mode.
  - [ ] Verify RBAC filtering and dynamic plugin tabs remain intact in both normal mode and Edit Mode.
  - [ ] Add Vitest component tests for Edit Mode toggle, reordering, hiding/unhiding, and reset.

---

## Phase 2 — Core Sites Module & Per-Site PHP/Nginx Switching

**Objective:** Add a first-class Sites management module supporting per-site domain creation, isolated Alpine Nginx + PHP-FPM containers (`pm = ondemand`), automatic `ProxyDatabase` routing, and version switching.

### Task 2.1: Sites Domain Models, Catalog & SQLite Store (`src/sites/`)
- **Files:**
  - Create: `src/sites/mod.rs`, `src/sites/catalog.rs`, `src/sites/db.rs`
  - Modify: `src/lib.rs`, `src/main.rs`
- **Scope:**
  - [ ] Define `Site`, `RuntimeKind` (`Static` | `PhpNginx`), `SiteStatus`, `SiteCreateRequest`, `SiteRuntimeUpdate`, `SiteRuntimeDriver` trait, and `SiteError`.
  - [ ] Curate supported version catalog (`Nginx`: `1.24`, `1.26`, `1.27`; `PHP`: `8.1`, `8.2`, `8.3`, `8.4`) with `is_allowed_*` validators.
  - [ ] Implement `normalize_domain` (lowercase, trailing-dot strip, IDNA punycode, label validation).
  - [ ] Implement `SitesDatabase` (`sites` table in `wadm.db` with unique normalized `domain`, `local_port`, `nginx_version`, `php_version`, resource limits, status).
  - [ ] Add comprehensive unit tests for domain validation, catalog allowlists, and `SitesDatabase` CRUD.

### Task 2.2: Config Templates & `ContainerSiteDriver` (`src/sites/`)
- **Files:**
  - Create: `src/sites/templates.rs`, `src/sites/container_driver.rs`
- **Scope:**
  - [ ] Build `nginx.conf` generator (static & PHP-FPM `fastcgi_pass` templates) and `php-fpm` / `php.ini` generator (`pm = ondemand`, `pm.process_idle_timeout = 10s`, bounded `pm.max_children`, opcache defaults).
  - [ ] Build `docker-compose.yml` generator pinned to curated `nginx:<ver>-alpine` + `php:<ver>-fpm-alpine` images with `mem_limit` / `cpus` caps and confined `$WADM_DATA_DIR/sites/<id>/` bind mounts.
  - [ ] Implement `ContainerSiteDriver`:
    - Port allocation (`127.0.0.1:<port>`) synchronized with `ProxyDatabase` / `used_proxy_ports`.
    - `create_site`, `start_site`, `stop_site`, `restart_site`, `switch_runtime` (pre-pull + `nginx -t` / `php-fpm -t` validation + rollback on failure), and `delete_site`.
    - Upsert/remove domain routes in `ProxyDatabase` (`src/proxy/db.rs`) so `proxy_domain_or_static_handler` routes traffic seamlessly.
  - [ ] Add unit tests for generated `nginx.conf`, `fpm-pool.conf`, compose YAML, and rollback logic (mocked driver tests).

### Task 2.3: Sites REST API & JobManager Integration (`src/api/sites.rs`)
- **Files:**
  - Create: `src/api/sites.rs`
  - Modify: `src/api/mod.rs`
- **Scope:**
  - [ ] Wire endpoints:
    - `GET /api/sites/runtimes`
    - `GET /api/sites` & `POST /api/sites`
    - `GET /api/sites/{id}` & `DELETE /api/sites/{id}`
    - `PATCH /api/sites/{id}/runtime`
    - `POST /api/sites/{id}/{start|stop|restart}`
  - [ ] Execute container pull/create/runtime-switch operations as `JobManager` jobs (`src/jobs/mod.rs`) returning `job_id` for SSE progress streaming.
  - [ ] Enforce RBAC (`Viewer` read-only, `Operator`/`Admin` mutate) and `AuditLogger` events.
  - [ ] Add API integration tests covering RBAC boundaries, invalid runtime version rejection, duplicate domain conflict (`409`), and job creation.

### Task 2.4: Sites Management UI (`web/src/components/Sites.tsx`)
- **Files:**
  - Create: `web/src/components/Sites.tsx`
  - Modify: `web/src/App.tsx`, `web/src/types/index.ts`
- **Scope:**
  - [ ] Register `'sites'` tab (`Sites / Web`) in `NAV_ITEMS` and `LayoutContext` default layout.
  - [ ] Build Sites overview table/cards showing domain, status badge, Nginx version badge, PHP version badge, port/proxy status, and quick controls.
  - [ ] Build Create Site modal (domain, static vs Nginx+PHP, Nginx version selector, PHP version selector, RAM/CPU cap presets) hooked to `JobProgressModal`.
  - [ ] Build inline/drawer **Switch Runtime** dialog allowing independent PHP and Nginx version updates with live job progress.
  - [ ] Add Vitest component tests for rendering, creating a site, and switching PHP/Nginx versions.

---

## Phase 3 — Runtime Tuning, Logs, SSL/DNS Hooks & Dashboard Widget

**Objective:** Give site operators full control over per-site configuration, logs, SSL/DNS automation, and dashboard visibility.

### Task 3.1: Per-Site `php.ini` / `nginx.conf` Config Editor & Log Viewer
- **Files:**
  - Modify: `src/sites/templates.rs`, `src/sites/container_driver.rs`, `src/api/sites.rs`, `web/src/components/Sites.tsx`
- **Scope:**
  - [ ] Add `GET /api/sites/{id}/config` and `PUT /api/sites/{id}/config` for structured PHP settings (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `display_errors`) plus custom Nginx server block rules.
  - [ ] Validate Nginx config (`nginx -t`) in container before reload; restore previous config automatically on validation error and return line-level diagnostics.
  - [ ] Add `GET /api/sites/{id}/logs` (`access`, `error`, `php-fpm`) and UI log tail viewer.

### Task 3.2: 1-Click SSL, DNS & File Explorer Integration
- **Files:**
  - Modify: `web/src/components/Sites.tsx`, `src/api/sites.rs` (and wire existing `src/ssl/` + `src/dns/` flows)
- **Scope:**
  - [ ] Add **"Configure DNS"** shortcut from each site row/detail panel reusing `PlanPreviewDialog` (`src/dns/`).
  - [ ] Add **"Issue SSL Certificate"** action wired into `src/ssl/` so HTTPS for the site's domain works end-to-end through WADM's edge TLS termination.
  - [ ] Add **"Open Files"** button deep-linking into `FileExplorer` at the site's docroot.

### Task 3.3: `sites-overview` Dashboard Widget
- **Files:**
  - Modify: `web/src/components/Dashboard.tsx`, `web/src/context/LayoutContext.tsx`
- **Scope:**
  - [ ] Add a `sites-overview` card (active/stopped sites count, runtime breakdown, quick navigate to `Sites`) that participates in Edit Mode drag-and-drop and show/hide.

---

## Phase 4 (Future / Optional) — Host-Native `HostFpmSiteDriver`

**Objective:** Support ultra-low-memory VPSs (512 MB–1 GB) where Docker container overhead is undesired.

- Implement `HostFpmSiteDriver` behind the existing `SiteRuntimeDriver` trait:
  - Per-distro PHP-FPM version detection/installation helpers in `src/drivers/package.rs`.
  - Per-site PHP-FPM pool configs under `/etc/php/<ver>/fpm/pool.d/wadm-<site>.conf` with dedicated OS users and `open_basedir` isolation.
  - Host Nginx vhost generation routing `fastcgi_pass unix:/run/php/php<ver>-fpm-<site>.sock` (noting Nginx itself remains a single host-wide version in this mode).
