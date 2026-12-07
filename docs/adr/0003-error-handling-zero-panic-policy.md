# ADR 0003: Zero-Panic Production Error Handling & Poison-Safe Mutex Policy

## Status

Accepted

## Context

In production paths, the cluster hub (`src/cluster/hub.rs`) used `.lock().unwrap()` when acquiring `std::sync::Mutex` locks, and `src/api/auth.rs` used `.expect("valid timestamp")` on fallible operations. Both patterns risk cascading panics: if a mutex becomes poisoned (e.g., a thread panics while holding the lock), every subsequent `.unwrap()` on that lock will panic in turn, potentially taking down request handlers and RPC tasks across the node. Similarly, `.expect()` on edge conditions (malformed input, boundary timestamps, platform-dependent values) turns recoverable runtime states into process-level failures. In an async runtime, a single unexpected panic can poison shared state and propagate failure to unrelated tasks, undermining the availability of the cluster hub and the API layer.

## Decision

We enforce the following policy for all runtime (non-test) code:

1. **Poison-safe mutex locking.** All `std::sync::Mutex` locks in runtime code must recover from poisoning rather than panic:

   ```rust
   let guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
   ```

   This treats a poisoned lock as a recoverable condition, preserving access to the guarded data instead of cascading panics.

2. **No fallible `.expect()` in production paths.** Replace `.expect()` calls on fallible operations with safe arithmetic (e.g., `checked_add`, `saturating_*`, explicit range validation) or explicit error propagation (`?` with a typed error, mapped to an API/RPC error response).

3. **Panic-inducing calls restricted.** `unwrap()` and `expect()` are permitted strictly in `#[cfg(test)]` code or in fail-fast startup initialization within `main`, where an immediate, loud failure is the correct behavior. They must not appear in request-handling, RPC, or background task paths.

## Consequences

- Request and RPC handling become resilient to lock poisoning and edge-condition inputs; a single failing task can no longer cascade into cluster-wide panics.
- Async tasks run with zero unexpected panics, improving availability and making failure modes observable through returned errors rather than aborted tasks.
- Error handling becomes explicit and typed in the API/auth and hub layers, at the cost of slightly more verbose code compared to `.unwrap()`/`.expect()`.
- Fail-fast behavior remains available where appropriate (startup in `main`, tests), preserving developer ergonomics for invariant violations that indicate programming errors.
