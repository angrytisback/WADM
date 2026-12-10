# One-Click DNS and SSL Setup (Cloudflare first) — Design

Status: draft for approval · Date: 2026-12-11

## Intent and why

WADM is a server management panel. Operators who host mail, web apps and the panel itself on their own domains today have to create DNS records by hand (MX, SPF, DKIM, DMARC, A records) and get certificates separately. Hosted products such as Zoho Mail and Brevo let a user connect their DNS provider once and then offer "set it up for me". WADM should do the same:

1. An Admin connects Cloudflare once (an API token).
2. When an app that needs DNS is installed (the App Store `mailserver`), WADM shows exactly which records it would create and, on approval, creates them.
3. For the panel itself, WADM creates the records for its public hostname and obtains its SSL certificate in one flow.

Success looks like: a fresh server, a domain on Cloudflare, and a working mail server plus HTTPS panel after connecting the token and approving two previews, with no DNS zone editing by hand.

## Guiding principle: the easiest possible experience

Approved by the user as the overriding product goal. In practice:

- **One decision per screen.** Connecting Cloudflare is a single token field with a short "how to create the token" help and a direct link to the Cloudflare token page; the token's required scope is pre-described so the user can copy it.
- **Ask for the minimum.** The domain and zone are detected from what the user already typed (app domain, panel hostname); the public IP is detected; the DKIM key is read from the container. The user never types a record value.
- **Offer, don't interrogate.** After installing `mailserver` or setting a panel hostname, WADM proposes "Set up DNS for me" with the plan already computed; the user presses one button to approve.
- **Plain language and visible progress.** The preview reads as sentences ("mail for example.com will be delivered to mail.example.com"), with the raw records one click away; applying shows live per-record progress through the job stream.
- **Failures say what to do next.** Every error maps to a fix (token lacks permission → which permission; record conflict → keep mine / replace; PTR missing → exact text to give the hosting provider).
- **Safe by default, never scary.** Nothing is overwritten without a clear, single confirmation; everything WADM created can be undone with one button.

## Goals

- Provider-independent DNS core; Cloudflare is the first (and only v1) provider.
- Preview-then-apply for every DNS change; nothing is written without an explicit approval of the shown plan.
- Mail wizard for the existing `mailserver` template (docker-mailserver + Roundcube): MX, host A/AAAA, SPF, DKIM, DMARC, autoconfig/autodiscover.
- Panel wizard: A/AAAA for the WADM hostname, then a certificate through the existing Let's Encrypt flow.
- DNS-01 certificate issuance through the same provider (including wildcard), so ports 80/443 need not be reachable for validation.
- Idempotent re-runs, and removal of records WADM created.

## Non-goals (v1)

- Other DNS providers (the interface allows them; implementing them is later work).
- Mailcow or any other mail stack. The existing `mailserver` template stays (user decision).
- Wiring issued certificates into the mail containers (TLS for ports 465/993). Records and certificate issuance are covered; mounting certs into docker-mailserver is a follow-up.
- PTR / reverse DNS: it is set at the server provider, not in Cloudflare. The wizard lists it as a manual checklist item and can verify it, but never changes it.
- Registrar or nameserver changes; zone creation; DNSSEC management.
- Acting as an authoritative DNS server.

## Anti-goals

- Silently overwriting or deleting a record the user already has.
- A token that is readable after it has been stored (UI, API, logs, audit trail, file API).
- A token with broader power than DNS editing for the chosen zone being quietly accepted.

## Constraints from the existing system

- Backend: Actix handlers in `src/api/*`, drivers behind a registry, long operations as `JobManager` jobs (`src/jobs/mod.rs`), SQLite stores (`SslDatabase` style), audit via `AuditLogger`, RBAC through `AuthenticatedUser`/`RequireAdmin`.
- SSL: `src/ssl/acme.rs` implements HTTP-01 only, using `instant-acme` 0.8; the renewal daemon is `src/ssl/renewal.rs`. DNS-01 plugs in next to HTTP-01.
- App Store: `src/apps/manifest.rs` templates; `mailserver` uses `hostname: mail`, `domainname: {{DOMAIN}}`, publishes ports 25/143/465/587/993/995 and has no volume for `/tmp/docker-mailserver`, which is where DKIM keys are generated. The template must gain that volume.
- `reqwest` 0.13 is already a dependency. There is no encryption-at-rest crate outside the vendored Korgan crate.
- File API denylist and `WADM_FILE_ROOTS` (ADR-0005) already protect secrets under the data directory; the new key and credential files must be covered by them.
- Tests: Rust unit/integration, vitest for the web UI, and the 4-tier Playwright E2E suite. Real Cloudflare must never be called from tests.

## Approaches considered

1. **Provider-independent DNS core + wizards on top (chosen).** A `DnsProvider` trait (list/create/update/delete records, verify token); Cloudflare implements it. Wizards build a *plan* (list of desired records) and hand it to a generic planner/applier. Costs a little more up front than hard-coding, but a second provider is then one file, and DNS-01 reuses the same trait.
2. **Cloudflare calls embedded in each wizard.** Fastest for v1, but every wizard and the DNS-01 code re-implement API handling and a second provider means a rewrite. Rejected.
3. **Shell out to external tools (lego, certbot plugins, octodns).** New runtime dependencies and processes, weaker control over preview/approval and error reporting. Rejected.

Picked by the author on the user's instruction to choose the most sensible design ("diğer kararları en mantıklısı neyse öyle yap"); the user explicitly delegated these calls.

## Design

### Components

- `src/dns/mod.rs` — types: `RecordType` (A, AAAA, CNAME, MX, TXT, SRV, CAA), `DnsRecord`, `DesiredRecord`, `Plan`/`PlanItem` (`Create | Update | Unchanged | Conflict`), `DnsProvider` trait.
- `src/dns/cloudflare.rs` — Cloudflare v4 REST client (`/zones`, `/zones/{id}/dns_records`, `/user/tokens/verify`). Base URL overridable with `WADM_CLOUDFLARE_API_BASE` (tests and mocks only).
- `src/dns/planner.rs` — pure functions: normalize names, compare desired vs existing, produce a `Plan`; no I/O, heavily unit-tested.
- `src/dns/credentials.rs` — credential store (see Security).
- `src/dns/wizards.rs` — builds desired record sets: `mail_records(domain, host, ip4, ip6, dkim)`, `panel_records(host, ip4, ip6)`.
- `src/api/dns.rs` — HTTP surface (below). Long operations run as jobs.
- `src/ssl/acme.rs` — gains a DNS-01 path using the same provider trait.
- Web: a "DNS" page (connect Cloudflare, list zones, list/edit records), a plan-preview dialog used by all wizards, entry points in the App Store install flow for `mailserver` and in the SSL page.

### API (all Admin-only, audited)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/dns/providers` | Connected providers (never the token). |
| PUT | `/api/dns/providers/cloudflare` | Store a token after verifying it and listing zones. |
| DELETE | `/api/dns/providers/cloudflare` | Forget the token. |
| GET | `/api/dns/zones` | Zones the token can edit. |
| GET | `/api/dns/zones/{id}/records` | Records of a zone (with WADM-managed flag). |
| POST | `/api/dns/plans` | Body `{kind: "mail"\|"panel", domain, host?, ip?}` → returns a `Plan` (read-only, nothing written). |
| POST | `/api/dns/plans/{id}/apply` | Applies a previously returned plan as a job; conflicts need `overwrite: [item ids]`. |
| POST | `/api/dns/plans/{id}/revert` | Removes the records that plan created. |

A plan has a short TTL and is bound to the user, zone and the exact record set; `apply` rejects expired, modified or foreign plans.

### Flows

**Connect.** Admin pastes a Cloudflare API token. WADM verifies it (`/user/tokens/verify`), lists the zones it can access, and requires at least one zone with DNS edit permission. It stores the token encrypted and returns only zone names.

**Mail (after install).** Installing `mailserver` still asks for the domain and port consent exactly as today. After the stack is up, the install result offers "Set up DNS". The wizard: finds the zone for the domain, determines the server's public IPv4 (and IPv6 if present), reads the DKIM public key from the running container, and builds records:

- `A`/`AAAA` `mail.<domain>` → server IP (DNS only, never proxied — mail ports cannot go through Cloudflare's proxy; the wizard forces `proxied=false`).
- `MX` `<domain>` → `mail.<domain>` priority 10.
- `TXT` SPF `<domain>`: `v=spf1 mx -all` (stricter than `~all`; shown in the preview so the user can see it).
- `TXT` DKIM `mail._domainkey.<domain>`: if the container has no key for the domain yet, the wizard generates one (`docker exec mailserver setup config dkim domain <domain>`), restarts the signing service, then reads the public key from the config volume. docker-mailserver signs with OpenDKIM or Rspamd depending on version and `ENABLE_RSPAMD`, and the key path differs; the template should pin an image version that the wizard supports, and the wizard must fail with a clear message on an unrecognized layout instead of publishing a wrong key.
- `TXT` DMARC `_dmarc.<domain>`: `v=DMARC1; p=none; rua=mailto:postmaster@<domain>` (start in monitor mode; moving to `quarantine`/`reject` is a later user choice).
- `CNAME` `autoconfig.<domain>` and `autodiscover.<domain>` → `mail.<domain>`; `SRV` `_submission._tcp`, `_imaps._tcp`.

The wizard then shows a post-apply checklist: records resolved (queried through public resolvers), PTR matches `mail.<domain>` (manual step if not), outbound port 25 reachable (informational), and the web UI link to Roundcube.

**Panel.** Admin enters the panel hostname (e.g. `panel.example.com`) on the SSL page or setup. WADM creates `A`/`AAAA` for it, waits for propagation, then runs the existing certificate flow, using HTTP-01 by default or DNS-01 when chosen or when a wildcard is requested.

**DNS-01.** The ACME order's `_acme-challenge` TXT records are created through the provider, validated, and removed in all cases (including failure). Wildcard names require DNS-01 and are enabled only when a provider is connected for the zone.

### Security

- **Token storage.** AES-256-GCM (or ChaCha20-Poly1305) with a random 32-byte key in `$WADM_DATA_DIR/.wadm_dns_key` created with mode 0600; ciphertext in the SQLite DNS store with a per-record nonce. Chosen library: a maintained RustCrypto crate (builder to confirm the crate is already in the dependency tree via Korgan before adding a new one). The key file and the DNS database are added to the file API denylist.
- **No echo.** The token is never returned by any endpoint, never logged, and redacted from error messages and job logs. Cloudflare error bodies are scrubbed of `Authorization`.
- **Least privilege.** Token verification lists the zones the token can access and requires at least one with DNS edit permission. WADM documents the minimal scope (`Zone:DNS:Edit` and `Zone:Zone:Read` for specific zones). Cloudflare's verify endpoint does not expose scopes, so a broader-than-needed token cannot be detected; the documentation recommends a zone-restricted token.
- **Zone confinement.** Every record name WADM writes must be the zone apex or a subdomain of it; the planner rejects anything else (prevents a crafted `domain` from writing into another zone the token can reach).
- **Ownership marker.** Records created by WADM carry a comment (`managed by wadm`) so revert removes only those records and the UI can distinguish them.
- **No silent overwrite.** A different existing record at the same name/type is a `Conflict`; applying it requires an explicit, per-item `overwrite` and records the previous value in the audit log.
- **RBAC.** Admin only, because the token is a credential for infrastructure outside the host. All writes audited (`DNS_PROVIDER_CONNECT`, `DNS_PLAN_APPLY`, `DNS_PLAN_REVERT`, `DNS_PROVIDER_DISCONNECT`).
- **Public IP.** Taken from the host's own interfaces and routes; if the address is private/CGNAT, the wizard asks for the public IP instead of calling an external "what is my IP" service (no data leaves the host unprompted).
- **SSRF.** The provider base URL is fixed to the Cloudflare API host; the override variable is documented as test-only and ignored unless set at process start.

### Error handling and edge cases

- Rate limiting / 429 and transient 5xx from Cloudflare: bounded retry with backoff; partial application reports exactly which items succeeded and can be retried or reverted.
- Zone not found, token lacks edit rights, domain not in any connected zone: clear error before any write.
- Existing identical record: `Unchanged`, not duplicated. Multiple TXT/SPF records for the same name: reported as conflict (two SPF records break SPF).
- TXT values over 255 characters (long DKIM keys) are split into quoted strings per RFC 7208/6376.
- IDN domains are converted to punycode before use; trailing dots and case are normalized.
- Cloudflare proxied (orange cloud) flag forced off for mail, SRV and `_acme-challenge`; for the panel hostname the user chooses (default off, because WADM serves its own TLS).
- Job interrupted mid-apply: the plan record keeps per-item state so apply is resumable and revert is safe.

### Testing

- Unit: planner (all four outcomes, SPF duplicates, TXT splitting, punycode, zone confinement), credential store (round trip, wrong key fails, no plaintext on disk), wizards (record sets for sample inputs).
- Integration: a local mock Cloudflare server (axum, in the test binary) implementing the used endpoints, including 429 and failure injection; API tests cover RBAC (Operator/Viewer denied), no token echo, plan expiry/tampering, overwrite consent, audit entries.
- DNS-01: ACME flow against the mock provider for the TXT create/cleanup behavior; live Let's Encrypt/Pebble is optional and not required in CI.
- Web: vitest for the connect form, plan-preview dialog, conflict confirmation.
- E2E tier: the suite runs against the mock via `WADM_CLOUDFLARE_API_BASE`.
- Mutation testing on the planner and credential modules (as done for the firewall).

### Documentation

README and user guide sections, API reference rows, an ADR (`0008-dns-core-and-provider-credentials`), CHANGELOG, `.env.example` (`WADM_CLOUDFLARE_API_BASE` marked test-only).

## Delivery order (each step independently useful)

1. DNS core, Cloudflare provider, encrypted credential store, connect/zones/records API + UI page.
2. Planner/apply/revert + preview dialog + panel hostname wizard.
3. Mail wizard (template volume for DKIM, post-install flow, checklist).
4. DNS-01 and wildcard certificates.

## Left to the builder

- Already-installed `mailserver` stacks lack the `/tmp/docker-mailserver` volume. The wizard detects this and offers a compose update (with the same consent rules as installing); new installs get the volume from the template.
- Choice of AEAD crate (prefer one already in `Cargo.lock`).
- Exact SRV set and TTL values (default TTL "auto"/300).
- Resolver used for the post-apply propagation check.
- UI layout of the DNS page and the preview dialog.

## Author's calls (to review)

- Admin-only for every DNS operation.
- SPF uses `-all` and DMARC starts at `p=none`.
- No external IP-lookup service; manual entry when behind NAT.
- Mail TLS wiring (certs into docker-mailserver) deferred to a follow-up (confirmed by the user: follow the author's recommendation).
- Plans are server-side objects with a short TTL rather than client-submitted record lists.
