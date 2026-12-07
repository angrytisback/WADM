# ADR 0004: Modular API Layer Boundaries and Asynchronous Offloading

## Status

Accepted

## Context

As the API layer in the WADM codebase grew, structural problems emerged where responsibilities became mixed and cross-module dependencies flowed in the wrong direction:

1. **Mixed business-domain and persistence logic:** The `src/api/jobs.rs` file combined job business-domain logic directly with database persistence and HTTP controllers. This mixing caused lower-level modules such as `ssl/renewal.rs`, `plugins/installer.rs`, and `cluster/agent.rs` to develop upward dependencies on `crate::api::jobs`. This violated the fundamental layered-architecture principle that "dependencies should flow inward."

2. **Bloated module:** The `src/api/system.rs` file had reached 2,128 lines. Having so many responsibilities in a single file made maintenance difficult, delayed code reviews, and made it harder to predict the side effects of changes.

3. **Blocking calls in asynchronous handlers:** Asynchronous HTTP handlers were directly calling blocking APIs such as `std::fs` and `std::process::Command`. These calls blocked Tokio worker threads, leading to latency and CPU starvation under high concurrency.

## Decision

Three main structural decisions were made to address the problems above:

1. **Separation of job persistence:** Job persistence, type definitions, and event logs will be moved under `src/jobs/`. The circular dependency between `jobs` and `plugins` will be broken through a shared `JobProgressSink` abstraction and a clean domain boundary. Thus `src/api/jobs.rs` will take on only HTTP-specific responsibilities.

2. **Splitting `src/api/system.rs`:** The bloated `src/api/system.rs` file will be split into focused submodules under `src/api/system/` and re-exported cleanly through `mod.rs`. This will preserve the existing public API surface externally while reorganizing the module's internal structure.

3. **Asynchronous offloading of blocking operations:** Blocking operations such as `std::fs` and `std::process::Command` that are called directly on asynchronous hot paths will be offloaded to a separate blocking pool using `tokio::task::spawn_blocking`. This will free up Tokio worker threads and keep the system responsive under concurrent load.

## Consequences

- **Clean inward dependency graph:** Lower-level modules will no longer develop upward dependencies on `crate::api::jobs`; dependencies will flow inward. The `src/jobs/` module will provide a shared domain layer usable by both the API layer and lower-level modules.

- **Zero public API breakage:** The split modules under `src/api/system/` will be re-exported cleanly through `mod.rs`, so existing call sites and the public API surface will be preserved unchanged. There will be no behavioral change externally.

- **Unblocked Tokio worker threads:** Thanks to the use of `spawn_blocking`, blocking filesystem and process calls will not block Tokio's worker threads; this will provide better latency and throughput under concurrent requests.
