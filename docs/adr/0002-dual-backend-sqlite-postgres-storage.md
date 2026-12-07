# ADR 0002: Dual-Backend Storage Architecture (Embedded SQLite WAL + Optional PostgreSQL/Redis)

## Status

Accepted

## Context

WADM is designed to run as a zero-dependency single-node Linux control panel. Users must be able to install and start the system on a fresh machine without provisioning external databases, message brokers, or cache servers. At the same time, larger or clustered deployments require a scalable, externally managed storage layer that survives process restarts and supports multiple application instances.

These two operating modes impose conflicting requirements:

- **Default / single-node mode** must work out of the box with no external services, no network dependencies, and minimal operational surface.
- **Clustered / external-scale mode** must support shared state across instances, durable rate limiting, and horizontal scaling via managed PostgreSQL and Redis.

A single storage backend cannot satisfy both without either forcing external dependencies on every user or crippling clustered deployments. The architecture therefore needs to select a backend at runtime based on configuration, without code duplication in the application layer.

## Decision

WADM adopts a **dual-backend storage architecture** selected at startup:

### Default (Embedded) Mode

- Two separate SQLite database files are used:
  - `$WADM_DATA_DIR/wadm.db` for the WADM control plane.
  - `$WADM_DATA_DIR/korgan.db` for the Korgan subsystem.
- Both databases run in **WAL (Write-Ahead Logging) mode** with `busy_timeout = 5000` to provide concurrent read access and bounded write contention.
- **Separate files are mandatory**: WADM and Korgan must never share a single SQLite database file, so that lock contention and WAL checkpointing in one subsystem cannot stall the other.
- Caching and rate limiting are provided by **in-memory implementations** by default.

### External (Clustered) Mode

- PostgreSQL is used as the primary relational store.
- Redis is used for shared cache and distributed rate limiting.
- Activation is **fail-closed**: external mode is entered **only when both** `DATABASE_URL` and `REDIS_URL` are set. If only one is present, startup fails rather than silently mixing backends or partially degrading.

The application consumes a storage interface that is implemented by both backends; the backend is chosen once at bootstrap and is not hot-swapped at runtime.

## Consequences

**Positive:**

- Zero external database setup for default users: a single-node installation requires no PostgreSQL, Redis, or network configuration.
- No SQLite lock contention between WADM and Korgan, because each subsystem owns a distinct database file with WAL and a bounded busy timeout.
- Clustered deployments gain durable, shared state through PostgreSQL and Redis without changing application code paths.
- Fail-closed activation prevents misconfigured hybrid states that would otherwise be difficult to diagnose.

**Negative / Trade-offs:**

- In default mode, in-memory rate limits are reset on process restart, so rate-limit state does not survive restarts or span multiple processes.
- Two SQLite files must be backed up and migrated in tandem; operational tooling must be aware of both.
- External mode introduces hard dependencies on both PostgreSQL and Redis availability, and partial outages are not tolerated by design.
- Behavior can differ subtly between modes (e.g., persistence of rate-limit counters), requiring documentation and targeted testing of both backends.
