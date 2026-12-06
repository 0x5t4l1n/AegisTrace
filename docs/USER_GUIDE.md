# KernVigil User Guide

The local administration console runs exclusively on `http://127.0.0.1:8080`.

## First-Time Setup (`#setup`)

1. Start KernVigil Admin (`npm run admin` or `docker compose up -d`) and open `http://127.0.0.1:8080`.
2. Enter your local unlock code from `~/.config/kernvigil-admin/unlock` and click **Unlock Admin**.
3. Enter your **Worker URL** (e.g., `https://kernvigil.example.com` or `http://127.0.0.1:8787` in dev) and your Cloudflare Access **client ID** and **client secret**, then click **Test and save connection**.
4. In **Enroll the first endpoint**, set retention periods, select approved categories, optionally configure **Excluded applications** and **Monitoring start/end hour (0–23)**, and click **Save settings and create enrollment code**.
5. Download `kernvigil-install.sh` from **One-step endpoint installer** or share the one-step command with the endpoint user.

## Fleet & Endpoint Management (`#endpoints`)

- **Filter & Sort**: Filter by status (`All`, `Online`, `Offline`, `Revoked`), **Device Group**, search text (name, OS, public IP, group, policy), or sort order.
- **Bulk Actions**: Select multiple endpoints using checkboxes to assign a **Policy** or **Device Group** in one operation.
- **Device Details (`#endpoints/<id>`)**: View the plain-English policy summary, public IP, CPU/memory charts, disks, network throughput, battery, services, **Approved processes**, **Application audit**, **Keyboard activity** chart, packages, and security events.
- **Credential Lifecycle**: Use **rotate**, **revoke** (immediately blocks further telemetry with `401`), or **remove** (deletes endpoint and linked telemetry).

## Monitoring Views

- **Overview (`#overview`)**: Fleet online/offline counts, active alerts, 5-minute CPU/memory averages, and 24-hour telemetry counts.
- **Keyboard Activity (`#keyboard`)**: Aggregate keystroke counts, mouse clicks/moves, active/idle durations, and session type (`wayland`/`x11`) with monitoring notice.
- **Application Audit (`#app_audit`)**: Searchable, paginated sanitized plain-text activity records for approved browsers and terminals.
- **Live Events (`#events`)**: Real-time stream across all telemetry categories with category filter chips and security investigation status controls.
- **Security Alerts (`#alerts`)** & **Detection Rules (`#rules`)**: Filter alerts by status (`open`, `acknowledged`, `resolved`) and tune rule thresholds.
- **Reports (`#reports`)**: Export aggregate telemetry summaries in **CSV** or **JSON** format.
- **Administration Settings (`#settings`)**: Configure retention windows (`telemetryDays`, `auditDays`, `keyboardDays`, `auditEventsDays`).

## Input Lab (`#lab`)

**Input Lab** is a separate, local-only diagnostic workspace:
- Individual key presses (`S`, `A`, `B`), completed words, press/release events, typing speed (`keys/min`, `WPM`), and accuracy are displayed **only** while the dedicated test pad has focus and an active session (**Start**).
- Capturing stops immediately when the test pad loses focus or when **Pause** / **Stop** is clicked.
- Nothing typed in **Input Lab** is ever stored on disk or transmitted to Cloudflare.

## Employee Self-Inspection

Employees can inspect their own active policy, consent status, schedule state, and sample telemetry anytime:
- CLI: `kernvigil inspect`
- Desktop GUI: `kernvigil window` → **My Telemetry**
