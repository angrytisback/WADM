# WADM & Korgan IAM Glossary

Canonical domain and architecture terminology used across WADM v0.99.0 and the embedded Korgan IAM v0.26.1 subsystem.

---

## C

**Cluster Agent**
Headless worker binary mode (`wadm --agent`) that connects outbound from a remote Linux host to a central Hub over a `/api/cluster/tunnel` WebSocket. Agents open zero inbound listening ports and execute dispatched telemetry, service, and container operations locally.

**Control Plane**
The primary WADM Hub server process (Actix-Web 4, port `8168` / `443`) serving the embedded React 19 UI, WADM REST/WebSocket APIs (`/api/*`), in-process Korgan IAM endpoints (`/api/v1/*`, `/api/korgan/*`), internal reverse proxy, and cluster tunnel dispatcher.

---

## F

**Fail-Closed Configuration**
Core operational policy across WADM and Korgan IAM: missing or inconsistent mandatory configuration (such as providing only one of `DATABASE_URL` or `REDIS_URL`, supplying invalid Ed25519/AES keys, or running without valid setup/authentication tokens) aborts startup or rejects the request rather than falling back to insecure defaults.

---

## H

**Hop-by-Hop Header Stripping**
RFC 9110 reverse-proxy sanitization applied in `src/proxy/service.rs`: headers nominated in the client `Connection` header plus standard hop-by-hop headers and spoofable forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) are removed before forwarding to internal application backends.

**Hub**
Central WADM server acting as the cluster coordinator. The Hub authenticates connecting node agents on `/api/cluster/tunnel`, tracks 15-second heartbeat liveness, and routes operator commands to target nodes.

---

## K

**Korgan Bridge**
In-process Actix-Web 4 to Axum 0.8 request bridge in `src/korgan/bridge.rs` using `tower::ServiceExt::oneshot`, paired with `src/middleware.rs` to verify both WADM HS256 tokens and Korgan EdDSA JWTs without cross-process hops.

**Korgan IAM**
Embedded Identity and Access Management crate (`crates/korgan`, v0.26.1) providing EdDSA (Ed25519) JWTs, `__Host-access_token` cookies, WebAuthn/Passkeys, TOTP MFA, OAuth2, KVKK/GDPR self-service data export and account erasure, and a SHA-256 hash-chained audit ledger.

**KVKK / GDPR Export**
Authenticated self-service endpoint in Korgan IAM that exports user profile, linked OAuth2/MFA credentials, session metadata, and audit history as machine-readable JSON.

---

## O

**Out-of-Process Plugin**
Extensible WADM plugin executed as an isolated child process managed by `src/plugins/`, communicating exclusively over Unix domain sockets via UDS JSON-RPC 2.0 so plugin faults cannot destabilize the control plane.

---

## P

**Passkey / WebAuthn**
FIDO2 WebAuthn passwordless credential supported by Korgan IAM for passwordless login and strong factor verification.

---

## R

**Reverse WebSocket Tunnel**
Outbound WebSocket control connection (`wadm --agent --hub-url ... --token ...`) established from a remote Cluster Agent to the Hub so remote servers behind NAT or firewalls do not require inbound open ports.

---

## S

**Setup Token**
High-entropy (>= 16 character) one-time bootstrap credential (`WADM_SETUP_TOKEN` or `<data dir>/.wadm_setup_token` with mode `0o600`) required to claim the initial WADM administrator account on first run. Automatically removed once setup completes.

---

## T

**TOTP (RFC 6238)**
Time-based One-Time Password second factor enforced for WADM administrative logins and available across Korgan IAM self-service profiles alongside single-use recovery codes.

---

## U

**UDS JSON-RPC 2.0**
Local Unix domain socket JSON-RPC 2.0 transport used between the WADM host (`src/plugins/`) and isolated out-of-process plugins under `$WADM_SOCKETS_DIR`.

---

## W

**WADM (Web Application Deployment Manager)**
Single-binary Linux server administration control plane written in Rust (Actix-Web 4 + Tokio) with an embedded React 19 / Vite 7 SPA and integrated Korgan IAM engine.

**WAL Mode**
SQLite Write-Ahead Logging mode (`journal_mode = WAL`) used by WADM (`wadm.db`) and Korgan's embedded single-node SQLite database (`korgan.db`) to enable concurrent readers and crash-safe persistence.

---

## Z

**Zero-Port-Exposure App Store**
WADM's Docker Compose application deployment model in which deployed services bind strictly to `127.0.0.1:<port>` or private internal container networks and are exposed only through WADM's authenticated internal reverse proxy (`/apps/<id>/` or subdomain routing).
