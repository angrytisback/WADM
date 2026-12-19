# NOTE: The root `Dockerfile` is the canonical build definition.
# This copy is kept in sync with the root `Dockerfile` for builds referencing `build/Dockerfile`.
# Run `docker build -f build/Dockerfile .` from the repository root.

# =============================================================================
# Stage 1: Frontend Build
# =============================================================================
FROM node:24-alpine AS frontend-builder

WORKDIR /app/web

COPY web/package.json web/package-lock.json ./
RUN npm ci --prefer-offline

COPY web/ ./
RUN npm run build

# =============================================================================
# Stage 2: Backend Build
# =============================================================================
FROM rust:alpine AS backend-builder

RUN apk add --no-cache build-base pkgconfig openssl-dev openssl-libs-static cmake perl

ENV SQLX_OFFLINE=true \
    OPENSSL_STATIC=true

WORKDIR /app

# Copy embedded frontend assets first (required by rust-embed at compile time)
COPY --from=frontend-builder /app/web/dist ./web/dist

# Pre-cache dependency compilation by building an empty workspace manifest first
COPY Cargo.toml Cargo.lock ./
COPY .cargo/ .cargo/
COPY crates/korgan/Cargo.toml crates/korgan/Cargo.toml
RUN mkdir -p src crates/korgan/src benches && \
    echo "fn main() {}" > src/main.rs && \
    touch src/lib.rs && \
    echo "fn main() {}" > crates/korgan/src/main.rs && \
    touch crates/korgan/src/lib.rs && \
    echo "fn main() {}" > benches/hot_paths.rs && \
    cargo build --release -p wadm && \
    rm -rf src crates/korgan/src benches

# Build actual source code
COPY src/ src/
COPY crates/korgan/ crates/korgan/
COPY benches/ benches/
RUN touch src/main.rs src/lib.rs crates/korgan/src/main.rs crates/korgan/src/lib.rs && \
    cargo build --release -p wadm

# =============================================================================
# Stage 3: Runtime Image
# =============================================================================
# Docker CLI + compose v2 plugin (static binaries) for App Store deployments
FROM docker:28-cli AS docker-cli

FROM debian:bookworm-slim AS runtime-base

LABEL org.opencontainers.image.licenses="AGPL-3.0-only"

# Runtime dependencies. WADM's package/firewall drivers speak apt/dnf/pacman and
# shell out via `sudo -n`, so the runtime image is Debian-based (not Alpine) for
# the panel's dependency checks and installers to work.
# - ca-certificates: TLS verification for HTTPS and ACME
# - smartmontools / pciutils: S.M.A.R.T. and PCI telemetry
# - bash: Interactive shell for web terminal
# - curl: Health check and script utilities
# - sudo: required by the apt driver (`sudo -n apt-get ...`)
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates smartmontools pciutils bash curl sudo && \
    rm -rf /var/lib/apt/lists/*

# Dedicated service user (uid 100 / gid 101 matches docker-compose.yml)
RUN groupadd --system --gid 101 wadm && \
    useradd --system --uid 100 --gid wadm --home-dir /var/lib/wadm --shell /usr/sbin/nologin wadm

# Docker CLI and compose plugin: lets the panel run `docker compose` against the mounted socket
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose

WORKDIR /opt/wadm

# Configure runtime directories and permissions
RUN mkdir -p /var/lib/wadm /run/wadm && \
    chown -R wadm:wadm /opt/wadm /var/lib/wadm /run/wadm

VOLUME ["/var/lib/wadm"]

EXPOSE 8168

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8168/api/health >/dev/null || exit 1

ENTRYPOINT ["/opt/wadm/wadm"]

# =============================================================================
# Release image (CI): packages the binaries built by the release workflow from
# release-bin/<arch>/wadm, so no Rust compilation runs under QEMU.
#   docker buildx build --target release --platform linux/amd64,linux/arm64 .
# =============================================================================
FROM runtime-base AS release

ARG TARGETARCH
COPY release-bin/${TARGETARCH}/wadm ./wadm
RUN chmod 0755 ./wadm

USER wadm

# =============================================================================
# Default image: builds everything from source (`docker build .`, docker compose)
# =============================================================================
FROM runtime-base AS runtime

# Compiled binary (contains embedded frontend assets)
COPY --from=backend-builder /app/target/release/wadm ./wadm

USER wadm
