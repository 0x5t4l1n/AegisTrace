# Changelog

## 1.0.0-rc.1

- Added configurable `AEGIS_ADMIN_PORT` and `localhost`/`127.0.0.1` Host/Origin validation in `admin/server.mjs` while preserving DNS rebinding and CSRF protections.
- Added process handle caching (`_PROCESS_CACHE`) for accurate multi-cycle process CPU% and PID-reuse cleanup, plus `0.1s` first-sample system CPU measurement.
- Added per-event fallback in `agent.py` when a batch receives HTTP `400`/`413`/`415`, and bounded D1 retention deletes (`LIMIT 5000`) in `worker/index.ts`.
- Added endpoint filtering, security alert filtering, and aggregate JSON report export to the local dashboard.
- Isolated Playwright E2E runner with dynamic port allocation and per-run D1 state, and expanded Python and TypeScript security/contract tests.
- Added `docs/THREAT_MODEL.md`.

## 0.1.0

- Introduced the Cloudflare Worker API, D1 storage, and endpoint administration dashboard.
- Replaced legacy input collection and log serving with consent-based Linux system telemetry and a local keyboard test workspace.
- Moved administration to a local, loopback-only application and removed Worker asset hosting.
- Added guided configuration, container packaging, cached distro update reporting, event search, aggregate exports, and rule thresholds.
