# ADR 0008: Provider-Independent DNS Core, Stored Plans and an Encrypted Provider Token

## Status

Accepted

## Context

WADM should set up DNS for the panel itself and for the mail stack (MX, SPF, DKIM, DMARC, autoconfig, autodiscover, SRV) in one click, and reuse the same connection for DNS-01 certificate validation. Writing records into someone's live zone is the riskiest thing the panel does after the terminal: a wrong record can take a domain's mail or website offline, and an API token with zone edit rights is a high-value secret.

## Decision

1. **Provider-independent core.** `src/dns/` defines a `DnsProvider` trait (zones, list/create/update/delete record), a pure planner that turns *desired* records plus *existing* records into a list of items (`create`, `update`, `unchanged`, `conflict`) and wizards that produce desired records. Cloudflare is one implementation (`src/dns/cloudflare.rs`).
2. **Plans are server-side objects.** The browser never submits record lists to apply. `POST /api/dns/plans` computes a plan (stored in `wadm.db`, owned by its creator, with an expiry) and the apply/revert endpoints operate on a plan id. Apply and revert run as `JobManager` jobs: they reconcile against the live zone first, never overwrite a differing record unless the admin ticked that item (`overwrite`), skip identical records, survive a restart (`recover_interrupted_plans`) and revert only touches what the plan created or updated.
3. **Encrypted token, Admin only.** The Cloudflare API token is encrypted with AES-256-GCM using a key in `$WADM_DATA_DIR/.wadm_dns_key` (0600, covered by the file-API denylist). It is never returned by the API, never logged and never written to the audit trail. All `/api/dns/*` endpoints require the Admin role.
4. **Containment.** Writes are limited to zones the token can edit, records are marked `managed by wadm`, address records must be public IPs, `proxied` is always `false`, and names are normalised and validated before they reach a provider or a container path.
5. **DNS-01 reuses the connection.** The ACME flow publishes `_acme-challenge` TXT records through the same provider, always removes them again (success or failure) and stores the challenge type so renewals repeat it. Wildcard certificates are DNS-01 only.

## Consequences

- Another DNS provider is one file implementing `DnsProvider`; the planner, wizards, verification and DNS-01 flow do not change.
- A Cloudflare outage blocks only the wizards and DNS-01 issuance; the panel and HTTP-01 certificates keep working.
- The token is a standing credential on the host. Anyone who can read both `wadm.db` and `.wadm_dns_key` (root, or an Operator with unrestricted file access, which is root-equivalent per ADR-0005 but still blocked by the denylist) can decrypt it. Use a token scoped to the needed zones (Zone: Read, DNS: Edit).
- Storing plans costs a table and a purge job but gives previews that cannot drift from what is applied, resumable partial applies and auditable reverts.
- Verification uses DNS-over-HTTPS (`cloudflare-dns.com`) so it works without resolver tooling; it reports `pending` rather than failing while records propagate.
