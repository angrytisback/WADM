default:
    just --list

scripts:
    bash -n scripts/install.sh scripts/uninstall.sh build.sh

frontend:
    cd web && npx tsc -b && npm run lint && npm test && npm run build

fmt:
    cargo fmt --all -- --check

clippy:
    SQLX_OFFLINE=true cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

doc:
    RUSTDOCFLAGS="-D warnings" SQLX_OFFLINE=true cargo doc --workspace --no-deps --locked

test:
    SQLX_OFFLINE=true cargo test --workspace --locked

links:
    lychee './**/*.md'

audit:
    cargo audit && cargo deny check

ci: scripts frontend fmt clippy doc test
