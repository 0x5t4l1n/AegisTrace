# Changelog

## 1.0.0-rc.2

- Rebranded the project from AegisTrace to **KernVigil** (*Vigilance at the Core.*), updating CLI (`kernvigil`), systemd service (`kernvigil.service`), package names, environment variables (`KERNVIGIL_*`), Worker/D1 (`kernvigil-test` / `kernvigil.0d4y.dev`), and GHCR (`ghcr.io/0x5t4l1n/kernvigil`).
- Added **Enterprise Application Audit** (`application_audit`) for approved browsers and terminals (`firefox`, `chrome`, `chromium`, `kitty`, `konsole`, `bash`, `zsh`) with strict credential/private-communication sanitization and `--audit-consent`.
- Added aggregate mouse click/move tracking, Wayland/X11 session detection, configurable monitoring hours (`schedule`), application exclusions (`excludedApplications`), and employee self-inspection (`kernvigil inspect` / **My Telemetry**).
- Upgraded **Input Lab** with real-time press/release events, completed word pills, animated keyboard visualization, and Start/Pause/Stop/Clear controls.
- Added fleet-scale endpoint filtering, sorting, pagination, bulk assignment, public IP tracking, plain-English policy summaries, and MkDocs Material documentation.

## 1.0.0-rc.1 (AegisTrace)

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
