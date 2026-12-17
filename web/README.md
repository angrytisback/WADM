# WADM Web UI (`web/`)

Embedded React 19 + TypeScript + Vite 7 single-page application for WADM. Built static assets in `web/dist/` are embedded into the `wadm` Rust binary at compile time via `rust-embed` (`src/proxy/mod.rs`).

## Prerequisites

- Node.js 20+ (CI uses Node 24)
- npm 10+

## Scripts

```bash
npm ci           # Install dependencies
npm run dev      # Start Vite dev server (proxies /api to WADM)
npm run lint     # Run ESLint across web/src
npm test         # Run Vitest unit tests (vitest run)
npm run build    # Type-check (tsc -b) and build production bundle to dist/
```

## Notes

- Run `npm run build` before `cargo build --release -p wadm` so `rust-embed` packages the latest UI bundle.
- License: `AGPL-3.0-only` (see [../LICENSE](../LICENSE)).
