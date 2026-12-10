# One-Click DNS and SSL Setup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An Admin connects Cloudflare once; WADM then previews and applies the DNS records (and SSL) for the `mailserver` app and for the panel hostname with one approval, and can undo them.

**Architecture:** A provider-independent `src/dns` module (`DnsProvider` trait, pure planner, encrypted credential store, plan/apply/revert service) with Cloudflare as its first implementation. Wizards only build lists of desired records; the planner diffs them against the zone; apply/revert run as `JobManager` jobs. DNS-01 reuses the same trait inside `src/ssl/acme.rs`.

**Tech Stack:** Rust (Actix, rusqlite, reqwest, instant-acme, axum for the test mock), `aes-gcm` at the version already in `Cargo.lock` (0.11.x, via Korgan), `idna` 1.x, React/TypeScript/vitest, Playwright E2E with a Python mock server.

**Spec:** `docs/superpowers/specs/2026-12-11-one-click-dns-design.md`

## Global Constraints

- Every DNS endpoint is Admin-only (`RequireAdmin`) and every write is audited with these action names: `DNS_PROVIDER_CONNECT`, `DNS_PROVIDER_DISCONNECT`, `DNS_PLAN_APPLY`, `DNS_PLAN_REVERT`.
- The Cloudflare token is never returned, logged, put in job logs, or included in error text; it is stored AES-256-GCM encrypted with a random 32-byte key in `$WADM_DATA_DIR/.wadm_dns_key` (mode 0600), fresh nonce per ciphertext.
- Every record name written must equal the zone apex or end in `.<zone>`; anything else is rejected before any API call.
- WADM-created records carry the comment `managed by wadm`; revert deletes only those.
- No silent overwrite: a differing record at the same name/type is a `Conflict`, applied only if its item id is listed in `overwrite`; the previous value goes to the audit details.
- Mail records, SRV and `_acme-challenge` records are always `proxied=false`. Panel hostname default `proxied=false`.
- SPF is `v=spf1 mx -all`; DMARC is `v=DMARC1; p=none; rua=mailto:postmaster@<domain>`; MX priority 10; default TTL 300.
- Public IP comes from local routes only; private/CGNAT/loopback/link-local addresses are never published (ask the user).
- Real Cloudflare is never contacted by tests. `WADM_CLOUDFLARE_API_BASE` and `WADM_DOH_BASE` are test-only overrides, read once at process start.
- TXT content over 255 chars is sent as quoted 255-char chunks.
- Plan TTL is 30 minutes. Plans are bound to user, zone and the exact item list.
- Local commits only; no push. Verification gates for every task: `cargo fmt --all -- --check`, `SQLX_OFFLINE=true cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, and for web changes `cd web && npx tsc -b && npm run lint && npm test`.

## Review Focus

1. A domain typed as `Example.COM.` or an IDN (`münchen.de`) is normalized to lowercase punycode without trailing dot before any comparison or write (Task 1).
2. A token that can read zones but cannot edit DNS fails at connect time with a message naming the missing permission, before anything is stored (Task 4).
3. A zone that already has two SPF TXT records is reported as a conflict for the SPF item, never merged or duplicated (Task 1).
4. Cloudflare returning 429/5xx halfway through apply leaves per-item state recorded; re-apply continues from the failed item and revert removes only what was created (Task 7).
5. A server behind NAT (private IP) produces a "tell me your public IP" requirement and never publishes a private address (Task 6).

## File Structure

- `src/dns/mod.rs` — types, `DnsProvider`, `DnsError`, `normalize_name`.
- `src/dns/planner.rs` — pure diff: desired vs existing → `PlanItem`s.
- `src/dns/credentials.rs` — key file + AEAD encrypt/decrypt.
- `src/dns/db.rs` — `DnsDatabase` (credential row, plan rows).
- `src/dns/cloudflare.rs` — Cloudflare client.
- `src/dns/wizards.rs` — `panel_records`, `mail_records`, DKIM/public-IP helpers.
- `src/dns/service.rs` — `DnsService` (provider access, plan create/apply/revert, verification).
- `src/api/dns.rs` — HTTP handlers.
- `tests/support/cloudflare_mock.rs` — axum mock of the used Cloudflare endpoints with failure injection.
- `web/src/components/DnsManagement.tsx`, `PlanPreviewDialog.tsx`, `DnsSetupOffer.tsx`.

---

## Phase 1 — DNS core and Cloudflare connection

### Task 1: Types, name normalization and planner

**Files:**
- Create: `src/dns/mod.rs`, `src/dns/planner.rs`; Modify: `src/lib.rs` (add `pub mod dns;`), `Cargo.toml` (`idna = "1"`)

**Interfaces:**
- Produces (used by all later tasks):
  - `enum RecordType { A, Aaaa, Cname, Mx, Txt, Srv, Caa }` (serde uppercase, `as_str()`)
  - `struct DesiredRecord { rtype: RecordType, name: String, content: String, ttl: u32, priority: Option<u16>, proxied: bool }`
  - `struct DnsRecord { id: String, rtype: RecordType, name: String, content: String, ttl: u32, priority: Option<u16>, proxied: bool, managed: bool }`
  - `struct Zone { id: String, name: String }`
  - `enum DnsError { Unauthorized, MissingPermission(String), NotFound(String), RateLimited, Upstream(String), Invalid(String) }` (`Display` never includes secrets)
  - `trait DnsProvider: Send + Sync` (`#[async_trait]`): `verify_token(&self) -> Result<Vec<Zone>, DnsError>` (errors with `MissingPermission` if no zone is editable), `list_zones`, `list_records(&self, zone_id: &str) -> Result<Vec<DnsRecord>, DnsError>`, `create_record(&self, zone_id: &str, r: &DesiredRecord) -> Result<DnsRecord, DnsError>`, `update_record(&self, zone_id: &str, record_id: &str, r: &DesiredRecord) -> Result<DnsRecord, DnsError>`, `delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError>`
  - `fn normalize_name(input: &str) -> Result<String, DnsError>`
  - `fn in_zone(name: &str, zone: &str) -> bool`
  - `enum PlanAction { Create, Unchanged, Conflict { existing: Vec<DnsRecord> } }`, `struct PlanItem { index: u32, desired: DesiredRecord, action: PlanAction }`
  - `fn plan(zone: &str, desired: &[DesiredRecord], existing: &[DnsRecord]) -> Result<Vec<PlanItem>, DnsError>`

- [ ] **Step 1: Write failing tests** in `src/dns/planner.rs` `#[cfg(test)]`:
  - `normalize_lowercases_strips_dot_and_punycodes`: `"Example.COM."`→`"example.com"`, `"münchen.de"`→`"xn--mnchen-3ya.de"`; `""`, `"a b.com"`, `"-x.com"` → `Invalid`.
  - `in_zone_requires_label_boundary`: `in_zone("mail.example.com","example.com")` true, `in_zone("example.com","example.com")` true, `in_zone("evilexample.com","example.com")` false, `in_zone("example.com.evil.org","example.com")` false.
  - `plan_marks_identical_record_unchanged_and_missing_as_create`.
  - `plan_conflicts_on_different_a_cname_mx_at_same_name` (CNAME also conflicts with any existing record of another type at that name).
  - `plan_spf_dkim_dmarc_txt_conflict_when_differing_but_other_txt_coexists`: existing `google-site-verification=…` TXT at the apex does not conflict with the SPF item.
  - `plan_reports_two_existing_spf_records_as_one_conflict_listing_both`.
  - `plan_rejects_name_outside_zone` → `Err(Invalid)`.
- [ ] **Step 2:** Run `SQLX_OFFLINE=true cargo test -p wadm --lib dns::planner` — expect compile failure / FAIL.
- [ ] **Step 3:** Implement the items above. `plan` is pure; TXT comparison ignores surrounding quotes and chunk boundaries; item `index` is the position in `desired`.
- [ ] **Step 4:** Rerun the same command — expect PASS; run the gates.
- [ ] **Step 5:** Commit `feat(dns): add record types, name normalization and planner`.

### Task 2: Encrypted credential store

**Files:** Create `src/dns/credentials.rs`, `src/dns/db.rs`; Modify `src/api/files.rs` (denylist), `Cargo.toml` (`aes-gcm` matching `Cargo.lock`)

**Interfaces:**
- Produces: `struct CredentialCipher` with `fn load_or_create(data_dir: &Path) -> Result<Self, String>`, `fn encrypt(&self, plaintext: &[u8]) -> Vec<u8>` (nonce‖ciphertext), `fn decrypt(&self, blob: &[u8]) -> Result<Vec<u8>, String>`.
- Produces: `struct DnsDatabase` with `fn new(db_path: PathBuf, cipher: CredentialCipher) -> Result<Self, rusqlite::Error>`, `fn new_in_memory(cipher) -> …`, `set_token(&self, provider: &str, token: &str)`, `get_token(&self, provider: &str) -> Result<Option<String>, String>`, `delete_token(&self, provider: &str)`, `has_token(&self, provider: &str) -> bool`. Plan tables are added in Task 7.

- [ ] **Step 1: Failing tests:** `cipher_round_trips_and_uses_fresh_nonce` (two encryptions of the same input differ), `wrong_key_fails_to_decrypt`, `key_file_is_created_with_mode_0600_and_reused`, `token_is_not_stored_in_plaintext` (read the SQLite file bytes; token substring absent), `delete_token_removes_it`. In `src/api/files.rs` tests: `.wadm_dns_key` is denied for read and write for every role (same pattern as the existing credential-denylist tests).
- [ ] **Step 2:** Run `cargo test -p wadm --lib dns::` — FAIL.
- [ ] **Step 3:** Implement. Add `.wadm_dns_key` to the secrets denylist in `src/api/files.rs`.
- [ ] **Step 4:** Run tests and gates — PASS.
- [ ] **Step 5:** Commit `feat(dns): add encrypted credential store`.

### Task 3: Cloudflare provider and mock server

**Files:** Create `src/dns/cloudflare.rs`, `tests/support/cloudflare_mock.rs`, `tests/dns_cloudflare.rs`

**Interfaces:**
- Produces: `struct CloudflareProvider`; `fn new(base_url: &str, token: &str) -> Self`; `fn default_base_url() -> String` (reads `WADM_CLOUDFLARE_API_BASE` once, else `https://api.cloudflare.com/client/v4`); implements `DnsProvider`; `fn format_txt_content(s: &str) -> String` (quoted 255-char chunks).
- Produces (test support): `CloudflareMock::start(config: MockConfig) -> CloudflareMock` with `base_url()`, `records(zone)`, `fail_next(n, status)`, `MockConfig { zones: Vec<(String,String)>, token: String, can_edit: bool, records: Vec<DnsRecord> }`.

- [ ] **Step 1: Failing tests** in `tests/dns_cloudflare.rs` (use `#[path = "support/cloudflare_mock.rs"] mod cloudflare_mock;`): `verify_token_lists_zones`, `verify_token_without_edit_permission_returns_missing_permission` (message names "DNS: Edit"), `wrong_token_returns_unauthorized`, `create_update_delete_round_trip_sets_managed_comment`, `list_records_reports_managed_flag`, `long_txt_is_sent_as_quoted_chunks` (inspect what the mock received), `rate_limit_429_returns_rate_limited_after_bounded_retries` (mock `fail_next(10, 429)`; provider gives up after 3 retries), `transient_500_is_retried_then_succeeds`, `error_text_never_contains_the_token`.
- [ ] **Step 2:** Run `cargo test -p wadm --test dns_cloudflare` — FAIL.
- [ ] **Step 3:** Implement with `reqwest`; retry/backoff 3 tries (250 ms, 1 s, 3 s; `Retry-After` honored up to 5 s); `proxied` and `comment` fields mapped; pagination (`per_page=100`) followed on list calls. Mock is an axum app on `127.0.0.1:0` implementing `GET /user/tokens/verify`, `GET /zones`, `GET/POST /zones/{id}/dns_records`, `PUT/DELETE /zones/{id}/dns_records/{rid}`, requiring `Authorization: Bearer <token>`.
- [ ] **Step 4:** Run tests and gates — PASS.
- [ ] **Step 5:** Commit `feat(dns): add Cloudflare provider with test mock`.

### Task 4: Connect / zones / records API

**Files:** Create `src/dns/service.rs`, `src/api/dns.rs`, `tests/dns_api.rs`; Modify `src/api/mod.rs`, `src/main.rs` (construct `DnsDatabase`, `DnsService`, `app_data`), `src/jobs/mod.rs` only in Task 7.

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces: `struct DnsService` with `fn new(db: Arc<DnsDatabase>, base_url_override: Option<String>) -> Arc<Self>`, `async fn provider(&self) -> Result<Arc<dyn DnsProvider>, DnsError>` (`Unauthorized` when no token), `async fn connect(&self, token: &str) -> Result<Vec<Zone>, DnsError>` (verifies first, stores only on success).
- Produces routes: `GET /api/dns/providers` → `[{provider:"cloudflare", connected: bool}]`; `PUT /api/dns/providers/cloudflare` body `{token}` → `{zones:[{id,name}]}`; `DELETE /api/dns/providers/cloudflare`; `GET /api/dns/zones`; `GET /api/dns/zones/{id}/records`.

- [ ] **Step 1: Failing tests** in `tests/dns_api.rs` (harness: full Actix app like `tests/security_hardening.rs`, `DnsService` pointed at the mock): `viewer_and_operator_get_403_on_every_dns_route`, `connect_returns_zones_and_never_echoes_token` (response body, `/api/dns/providers`, audit log rows and server logs do not contain the token), `connect_with_read_only_token_returns_400_naming_missing_permission_and_stores_nothing`, `connect_with_bad_token_returns_400_unauthorized_and_stores_nothing`, `disconnect_removes_token_and_zones_then_returns_409`, `records_marks_managed_ones`, `connect_and_disconnect_are_audited`.
- [ ] **Step 2:** Run `cargo test -p wadm --test dns_api` — FAIL.
- [ ] **Step 3:** Implement handlers with `RequireAdmin`; map `DnsError` to status codes (`Unauthorized`→400, `MissingPermission`→400, `RateLimited`→429, `Upstream`→502, `NotFound`→404, `Invalid`→400) with bodies `{error, fix}` where `fix` tells the user what to do. Register routes in `src/api/mod.rs`.
- [ ] **Step 4:** Run tests and gates; also `cargo test -p wadm --test security_hardening` to confirm nothing regressed — PASS.
- [ ] **Step 5:** Commit `feat(dns): add provider connection and zone/record API`.

### Task 5: DNS page in the web UI

**Files:** Create `web/src/components/DnsManagement.tsx`, `web/src/components/DnsManagement.test.tsx`, `web/src/api/dns.ts`; Modify `web/src/App.tsx` (lazy import, `case 'dns'`, `NAV_ITEMS` entry `{ id: 'dns', label: 'DNS', adminOnly: true }`), `web/src/types`.

**Interfaces:**
- Produces `web/src/api/dns.ts`: `getProviders()`, `connectCloudflare(token: string): Promise<{zones: DnsZone[]}>`, `disconnectCloudflare()`, `getZones()`, `getRecords(zoneId: string)`; types `DnsZone`, `DnsRecordView`.

- [ ] **Step 1: Failing tests** (`DnsManagement.test.tsx`): `shows_single_token_field_with_help_when_not_connected` (help names the required permissions "Zone → DNS → Edit" and "Zone → Zone → Read" and links to `https://dash.cloudflare.com/profile/api-tokens`), `connecting_shows_zones_and_clears_the_token_field`, `server_error_is_shown_with_its_fix_text`, `records_table_marks_wadm_managed_records`, `disconnect_asks_for_confirmation`.
- [ ] **Step 2:** `cd web && npx vitest run src/components/DnsManagement.test.tsx` — FAIL.
- [ ] **Step 3:** Implement following `SSLManagement.tsx` conventions (toasts, glass-panel styling, the `useModal` confirm dialog).
- [ ] **Step 4:** Run vitest, `tsc -b`, lint — PASS.
- [ ] **Step 5:** Commit `feat(web): add DNS provider connection page`.

---

## Phase 2 — Plans, apply/revert and the panel hostname wizard

### Task 6: Public IP detection and panel record set

**Files:** Create `src/dns/wizards.rs`

**Interfaces:**
- Produces: `fn classify_ip(ip: IpAddr) -> IpClass` (`Public | Private | Cgnat | Loopback | LinkLocal | Unspecified`), `fn detect_public_ips() -> DetectedIps { v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr> }` (UDP-connect trick to `192.0.2.1:9` / `[2001:db8::1]:9` reading `local_addr`; no packets leave; only `Public` addresses are returned), `fn panel_records(host: &str, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Result<Vec<DesiredRecord>, DnsError>` (A/AAAA only; error `Invalid("public_ip_required")` when both are `None`).

- [ ] **Step 1: Failing tests:** `classify_ip_covers_rfc1918_cgnat_loopback_linklocal_and_ula` (10.0.0.1, 172.16.0.1, 192.168.1.1, 100.64.0.1, 127.0.0.1, 169.254.1.1, `fd00::1`, `fe80::1` are non-public; 8.8.8.8, `2606:4700::1111` public), `panel_records_builds_a_and_aaaa_with_ttl_300_and_proxied_false`, `panel_records_without_any_public_ip_requires_one`, `panel_records_normalizes_host`.
- [ ] **Step 2:** Run `cargo test -p wadm --lib dns::wizards` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run tests and gates — PASS.
- [ ] **Step 5:** Commit `feat(dns): add public IP detection and panel record set`.

### Task 7: Plan store, apply/revert job and plan API

**Files:** Modify `src/dns/db.rs` (plan tables), `src/dns/service.rs`, `src/api/dns.rs`, `src/jobs/mod.rs` (new payload `DnsPlanOp { plan_id: String, op: DnsOp, overwrite: Vec<u32> }`, `DnsOp::{Apply, Revert}`; give `JobManager` an optional `Arc<DnsService>` the way `new_with_ssl` carries `ssl_db`; update `main.rs`), Create `tests/dns_plans.rs`

**Interfaces:**
- Produces: `DnsService::create_plan(&self, user: &str, kind: PlanKind, domain: &str, host: Option<&str>, ip: Option<IpAddr>) -> Result<StoredPlan, DnsError>` (`enum PlanKind { Panel, Mail }`; finds the longest-matching connected zone; calls wizards, fetches existing records, runs `planner::plan`; persists with `expires_at = now + 30 min`), `StoredPlan { id, zone_id, zone_name, kind, items: Vec<StoredItem>, expires_at, status }`, `StoredItem { plan_item, state: ItemState }`, `enum ItemState { Pending, Created{record_id}, Updated{record_id, previous: DnsRecord}, Skipped, Failed(String) }`.
- Produces routes: `POST /api/dns/plans` body `{kind, domain, host?, ip?}` → plan JSON (read-only); `POST /api/dns/plans/{id}/apply` body `{overwrite: number[]}` → `{job_id}`; `POST /api/dns/plans/{id}/revert` → `{job_id}`; `GET /api/dns/plans/{id}`.
- Apply rules: reject expired/unknown/foreign-user plans (404); a `Conflict` item not in `overwrite` stays `Skipped` and apply reports it; overwrite updates the first existing record and deletes the other listed duplicates, saving `previous`; continues from items whose state is `Pending` or `Failed`; revert deletes only records with state `Created` and restores `Updated` ones to `previous`.

- [ ] **Step 1: Failing tests** (`tests/dns_plans.rs`, mock + full app): `plan_is_read_only` (mock records unchanged after `POST /plans`), `plan_for_domain_in_no_connected_zone_is_400_before_any_write`, `apply_creates_records_with_managed_comment`, `apply_twice_is_idempotent_all_unchanged`, `conflict_without_overwrite_is_skipped_and_reported`, `conflict_with_overwrite_replaces_and_audits_previous_value`, `two_spf_records_overwrite_leaves_exactly_one`, `expired_plan_is_rejected`, `other_admins_plan_is_404`, `partial_failure_then_reapply_resumes_and_revert_removes_only_created` (mock `fail_next(1, 500)` on the third write with retries disabled in the test config), `revert_restores_overwritten_record`, `record_outside_zone_is_never_sent` (spy on the mock), `apply_and_revert_are_audited`.
- [ ] **Step 2:** Run `cargo test -p wadm --test dns_plans` — FAIL.
- [ ] **Step 3:** Implement; job logs list one line per record (`created mail.example.com A`), never the token.
- [ ] **Step 4:** Run tests and gates — PASS.
- [ ] **Step 5:** Commit `feat(dns): add plan store with apply and revert jobs`.

### Task 8: Plan preview dialog and panel hostname wizard (web)

**Files:** Create `web/src/components/PlanPreviewDialog.tsx`, `PlanPreviewDialog.test.tsx`; Modify `web/src/api/dns.ts` (`createPlan`, `applyPlan`, `revertPlan`), `web/src/components/SSLManagement.tsx`

**Interfaces:**
- Produces: `<PlanPreviewDialog plan={StoredPlan} onApply={(overwrite:number[])=>void} onCancel={()=>void} />`: sentences per item ("`panel.example.com` will point to 203.0.113.5"), raw records in a collapsible "Technical details", a per-conflict "Replace" checkbox defaulting to unchecked, one primary "Apply" button.

- [ ] **Step 1: Failing tests:** `renders_one_sentence_per_item_and_hides_raw_records_by_default`, `conflict_is_unchecked_by_default_and_apply_sends_empty_overwrite`, `checking_replace_sends_that_item_index`, `no_apply_button_when_nothing_to_do_shows_already_set_up`, and in `SSLManagement` tests: `set_up_dns_for_me_asks_for_ip_when_server_reports_public_ip_required`.
- [ ] **Step 2:** Run vitest on both files — FAIL.
- [ ] **Step 3:** Implement. In `SSLManagement`, when the Let's Encrypt domain is filled and Cloudflare is connected, show "Set up DNS for me" (plan → dialog → apply with live job progress via `JobProgressModal`), then enable the existing "Request certificate" button. When not connected, show a one-line "Connect Cloudflare" link to the DNS page instead of blocking the manual flow.
- [ ] **Step 4:** Run vitest, `tsc -b`, lint — PASS.
- [ ] **Step 5:** Commit `feat(web): add plan preview dialog and panel DNS setup`.

---

## Phase 3 — Mail wizard

### Task 9: Mail records, DKIM and template volume

**Files:** Modify `src/apps/manifest.rs` (add `maildconfig:/tmp/docker-mailserver` volume to `mailserver`, pin the DMS image to the tag the wizard supports instead of `latest`, add `maildconfig:` to `volumes:`), `src/dns/wizards.rs`, `src/api/apps.rs` (the install handler must reject a missing/invalid domain for `mailserver` with 400 instead of falling back to `example.com`), `src/api/dns.rs`; Create `tests/dns_mail.rs`

**Interfaces:**
- Produces: `fn mail_records(domain: &str, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>, dkim: &DkimKey) -> Result<Vec<DesiredRecord>, DnsError>` (A/AAAA `mail.<domain>`, MX, SPF, DKIM at `<selector>._domainkey.<domain>`, DMARC, CNAME `autoconfig`/`autodiscover` → `mail.<domain>`, SRV `_submission._tcp` (port 587) and `_imaps._tcp` (port 993) targeting `mail.<domain>`); `struct DkimKey { selector: String, public_txt: String }`; `fn parse_dkim_txt(file_contents: &str) -> Result<DkimKey, DnsError>` (parses DMS `mail.txt` BIND format, joins split quoted strings; unknown layout → `Invalid("unsupported_dkim_layout")`); `async fn read_or_create_dkim(container: &str, domain: &str) -> Result<DkimKey, DnsError>` (runs `docker exec` through the existing command driver, generating with `setup config dkim domain <domain>` and restarting the signer when the key is absent). `PlanKind::Mail` is wired into `create_plan`.

- [ ] **Step 1: Failing tests:** `mail_records_has_expected_set_for_example_com` (exact names/types/contents including `v=spf1 mx -all`, DMARC string, MX priority 10, all `proxied=false`), `parse_dkim_txt_joins_chunks_and_extracts_selector`, `parse_dkim_txt_rejects_unknown_layout`, `long_dkim_key_is_accepted_and_chunked_on_write` (mock sees quoted chunks), `mail_plan_without_running_container_is_409_with_fix_text`, `mailserver_install_without_domain_is_400`, and a template test that `mailserver` compose contains the `/tmp/docker-mailserver` volume and no `:latest` tag.
- [ ] **Step 2:** Run `cargo test -p wadm --test dns_mail` and `cargo test -p wadm --lib apps::` — FAIL.
- [ ] **Step 3:** Implement. For already-installed stacks lacking the volume, `create_plan` returns 409 `{error, fix: "update_mailserver_stack"}`; the compose-update endpoint is out of this task (Task 11).
- [ ] **Step 4:** Run tests and gates — PASS.
- [ ] **Step 5:** Commit `feat(dns): add mail record set and DKIM handling`.

### Task 10: Verification checklist

**Files:** Modify `src/dns/service.rs`, `src/api/dns.rs`; Create `src/dns/verify.rs`, `tests/dns_verify.rs`

**Interfaces:**
- Produces: `GET /api/dns/plans/{id}/verify` → `{checks: [{id, label, status: "ok"|"pending"|"manual"|"warn", fix?}]}`: one `records_visible` check per record type via DNS-over-HTTPS JSON at `WADM_DOH_BASE` (default `https://cloudflare-dns.com/dns-query`), `ptr_matches` (reverse lookup of the server IP equals `mail.<domain>`; `manual` with exact text for the hosting provider when not), `port25_hint` (informational), `webmail_link`.

- [ ] **Step 1: Failing tests** (DoH mock inside the test binary): `all_records_visible_reports_ok`, `missing_mx_reports_pending`, `ptr_mismatch_reports_manual_with_provider_text`, `doh_failure_reports_warn_not_error`.
- [ ] **Step 2:** `cargo test -p wadm --test dns_verify` — FAIL.
- [ ] **Step 3:** Implement with `reqwest`; no new dependency.
- [ ] **Step 4:** Tests and gates — PASS.
- [ ] **Step 5:** Commit `feat(dns): add post-apply verification checklist`.

### Task 11: Mail setup offer after install (web) and stack update

**Files:** Create `web/src/components/DnsSetupOffer.tsx`, `DnsSetupOffer.test.tsx`; Modify `web/src/components/AppStore.tsx`, `src/api/apps.rs` (`POST /api/apps/mailserver/update-stack`, Admin, re-renders the compose with the new volume and restarts, with the usual consent/audit pattern)

**Interfaces:**
- Produces: `<DnsSetupOffer appId="mailserver" domain={string} onClose={()=>void} />`: if Cloudflare is not connected, an inline token step (reusing the connect form), then plan preview (Task 8 dialog), then live apply progress, then the checklist from Task 10 with the PTR instructions.

- [ ] **Step 1: Failing tests:** `offer_shows_connect_step_when_not_connected`, `offer_goes_straight_to_preview_when_connected`, `checklist_shows_manual_ptr_text`, `mailserver_install_modal_requires_a_mail_domain` (in `AppStore` test; today the domain field only exists for the subdomain mode), `offer_appears_once_after_the_mailserver_install_job_completes` and not for other apps.
- [ ] **Step 2:** vitest — FAIL.
- [ ] **Step 3:** Implement; hook into the install flow where `trackJob` completes for `mailserver`.
- [ ] **Step 4:** vitest, `tsc -b`, lint, and a Rust test for `update-stack` (403 for Operator, adds the volume, idempotent) — PASS.
- [ ] **Step 5:** Commit `feat(web): offer one-click DNS after mailserver install`.

---

## Phase 4 — DNS-01 and wildcard certificates

### Task 12: DNS-01 in the ACME flow

**Files:** Modify `src/ssl/acme.rs`, `src/ssl/db.rs` (new column `challenge TEXT NOT NULL DEFAULT 'http-01'` with migration), `src/ssl/renewal.rs`, `src/jobs/mod.rs` (`AcmeIssueCertificate` gains `challenge: AcmeChallengeKind`), `src/api/ssl.rs`; Create `src/ssl/dns01.rs`, `tests/dns01.rs`

**Interfaces:**
- Produces: `enum AcmeChallengeKind { Http01, Dns01 }`; `src/ssl/dns01.rs`: `fn challenge_record_name(identifier: &str) -> String` (strips `*.`, prefixes `_acme-challenge.`), `async fn present(provider: &dyn DnsProvider, zone_id: &str, zone: &str, identifier: &str, key_authorization_digest: &str) -> Result<String, DnsError>` (returns record id; `proxied=false`, TTL 60), `async fn cleanup(provider, zone_id, record_id)`; `issue_letsencrypt_certificate` takes the kind and, for `Dns01`, the provider and zone; wildcard (`*.example.com`) is allowed only with `Dns01`. `POST /api/ssl/letsencrypt` accepts `{domain, email, challenge?: "http-01"|"dns-01"}` (`*.` domains require `dns-01`, else 400); the chosen challenge is stored and reused by the renewal daemon.

- [ ] **Step 1: Failing tests:** `challenge_record_name_strips_wildcard`, `present_writes_txt_in_zone_and_cleanup_deletes_it` (mock), `cleanup_runs_even_when_validation_fails` (fake provider counting deletes; drive through the helper that wraps the order loop), `wildcard_with_http01_is_rejected_400`, `dns01_without_connected_provider_is_409_with_fix_text`, `ssl_db_migration_defaults_existing_rows_to_http01`, `renewal_uses_stored_challenge`.
- [ ] **Step 2:** `cargo test -p wadm --test dns01 --lib ssl::` — FAIL.
- [ ] **Step 3:** Implement with `instant-acme` 0.8 `ChallengeType::Dns01`; identifiers for a wildcard order are `Identifier::Dns("*.example.com")` plus the apex when requested; set challenge ready only after all TXT records are visible via the provider (poll the mock/provider list, then 20 s grace); cleanup in all paths.
- [ ] **Step 4:** Tests and gates — PASS. Document a manual Pebble run (not in CI) in the PR notes of Task 14.
- [ ] **Step 5:** Commit `feat(ssl): add DNS-01 validation and wildcard certificates`.

### Task 13: DNS-01 option in the SSL page

**Files:** Modify `web/src/components/SSLManagement.tsx`, its tests

- [ ] **Step 1: Failing tests:** `dns01_option_hidden_until_provider_connected`, `wildcard_checkbox_forces_dns01_and_prefixes_domain`, `request_sends_challenge_dns01`.
- [ ] **Step 2:** vitest — FAIL. **Step 3:** Implement (single "Use Cloudflare to validate (no open port 80 needed)" switch; wildcard under "Advanced"). **Step 4:** vitest, `tsc -b`, lint — PASS.
- [ ] **Step 5:** Commit `feat(web): add DNS-01 and wildcard options to SSL page`.

---

## Task 14: E2E, mutation testing and documentation

**Files:** Modify `tests/e2e_korgan/lib/mock_servers.py` (add `MockCloudflareServer`), `tests/e2e_korgan/lib/server.py` (env `WADM_CLOUDFLARE_API_BASE`), Create `tests/e2e_korgan/test_tier2_dns.py`; Create `docs/adr/0008-dns-core-and-provider-credentials.md`; Modify `README.md`, `docs/USER_AND_INTEGRATION_GUIDE.md`, `docs/API_REFERENCE.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `.env.example`

- [ ] **Step 1: Failing E2E tests:** `test_t2_dns_01_connect_preview_apply_revert_panel_hostname` (UI-level, Playwright: connect token, run panel wizard, assert mock records, revert), `test_t2_dns_02_viewer_cannot_open_dns_page`, `test_t2_dns_03_token_never_appears_in_any_response`.
- [ ] **Step 2:** Run the suite with `./tests/e2e_korgan/run_e2e.sh --build --tier 2` — new tests FAIL, then pass after harness wiring.
- [ ] **Step 3:** Run mutation testing on the planner and credential modules: `cargo mutants -p wadm -f src/dns/planner.rs -f src/dns/credentials.rs -- --lib`; add tests until no mutant survives except documented equivalents.
- [ ] **Step 4:** Write the ADR (decision: provider-independent core, plans as server objects, encrypted token, DNS-01 reuse; consequences: other providers are one file; Cloudflare outage blocks only wizards), docs rows, CHANGELOG, `.env.example` entries (`WADM_CLOUDFLARE_API_BASE`, `WADM_DOH_BASE` marked test-only). Run `lychee README.md docs ARCHITECTURE.md CHANGELOG.md`.
- [ ] **Step 5:** Run the full gate (fmt, clippy, `cargo test --workspace --locked`, web tsc/lint/vitest, full E2E, count must be 233 plus the new tests, all passing) and commit `test(dns): add E2E coverage; docs: document one-click DNS`.
