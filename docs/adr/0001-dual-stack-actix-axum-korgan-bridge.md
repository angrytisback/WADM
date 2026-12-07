# ADR 0001: Dual-Stack Actix-Web & Axum In-Process Korgan IAM Bridge

## Status

Accepted

## Context

WADM is built on Actix-Web 4 as a single binary serving the `/api/*` REST surface together with the SPA fallback (`.default_service`). We need to integrate Korgan v0.26.1 as our IAM provider. Korgan is implemented as an Axum 0.8 service and ships its router as a `tower::Service`.

Mounting Korgan behind its own reverse-proxy listener or as a separate process would mean:
- an extra network/TCP hop between WADM and Korgan for every authenticated request,
- a second deployable artifact and lifecycle to manage,
- duplicated configuration for TLS, loopback binding, and metrics exposure,
- risk of drifting middleware stacks between the two surfaces.

We must integrate Korgan without breaking the existing `/api/*` routes, the SPA fallback, and the operational guarantees WADM already provides (client address propagation, multi-cookie responses, standardized error bodies, and a loopback-restricted `/metrics` endpoint).

## Decision

We embed the Korgan Axum router inside the WADM Actix-Web application as an **in-process bridge**, implemented in `src/korgan/bridge.rs`.

The bridge works as follows:

- The Korgan `axum::Router` is converted into a `tower::Service` and driven via `tower::ServiceExt::oneshot` from an Actix-Web handler.
- The bridge is registered on the Actix `App` **before** `.default_service`, so that:
  - existing `/api/*` routes keep precedence,
  - unmatched requests that belong to Korgan (IAM routes) reach the bridge,
  - the SPA fallback continues to catch everything else.
- The Actix request is translated into an `http::Request` consumable by the tower service, and the resulting `http::Response` is translated back into an Actix response. Body bytes are forwarded verbatim.
- `ConnectInfo<SocketAddr>` is preserved across the boundary, so Korgan sees the real client address exactly as Actix resolved it.
- Multi-`Set-Cookie` headers are forwarded without collapsing, preserving Korgan's session and CSRF cookie semantics.
- Error responses are emitted as RFC 9457 `ProblemDetails` documents in both directions, so the bridge does not alter error shape.
- The `/metrics` endpoint remains guarded by the existing loopback-only check; the bridge does not widen its exposure.

Because the bridge runs in the same process, Korgan's Axum handlers execute inside the Actix runtime with no additional TCP hop and no serialization boundary beyond the `http` request/response translation.

## Consequences

**Positive**

- Single binary: WADM and Korgan ship and deploy as one artifact.
- Zero extra TCP hop: IAM checks are in-process function calls, keeping latency low.
- Full fidelity: client address, multi-cookie semantics, RFC 9457 problem details, and the `/metrics` loopback guard all behave identically to a native Axum deployment.
- Existing `/api/*` routes and SPA fallback are preserved by registration order, requiring no route rewrites.

**Negative**

- The binary links two HTTP stacks (Actix-Web 4 and Axum 0.8), increasing compile time and binary size.
- Two middleware/extension models coexist, which raises the maintenance and review burden for cross-cutting concerns (tracing, limits, timeouts).
- The `ServiceExt::oneshot` bridge adds a translation layer that must be kept in sync with both stacks' `http` versions.

The dual-stack cost is accepted for now and has been recorded in `DECISIONS_NEEDED.md` for future unification onto a single HTTP stack.
