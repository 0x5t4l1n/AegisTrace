# KernVigil

**Vigilance at the Core.**

![KernVigil — Vigilance at the Core](docs/assets/kernvigil-banner.jpg)

[![CI](https://github.com/0x5t4l1n/KernVigil/actions/workflows/ci.yml/badge.svg)](https://github.com/0x5t4l1n/KernVigil/actions/workflows/ci.yml)
[![Admin Container](https://github.com/0x5t4l1n/KernVigil/actions/workflows/admin-image.yml/badge.svg)](https://github.com/0x5t4l1n/KernVigil/actions/workflows/admin-image.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/0x5t4l1n/KernVigil?include_prereleases)](https://github.com/0x5t4l1n/KernVigil/releases)
[![PyPI](https://img.shields.io/pypi/v/kernvigil)](https://pypi.org/project/kernvigil/1.0.0rc2/)
[![Python](https://img.shields.io/pypi/pyversions/kernvigil)](https://pypi.org/project/kernvigil/)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2F0x5t4l1n%2Fkernvigil-blue)](https://github.com/0x5t4l1n/KernVigil/pkgs/container/kernvigil)
[![Platform](https://img.shields.io/badge/Linux-Fedora%20%7C%20Debian%20%7C%20Ubuntu%20%7C%20Arch-informational)](docs/INSTALLATION.md)

---

## What is KernVigil?

KernVigil is an open-source Linux endpoint monitoring, enterprise security auditing, and system observability framework. Each organization deploys its own Cloudflare Worker + D1 backend, operates its administration dashboard strictly on localhost (`http://127.0.0.1:8080`), and enrolls only explicitly authorized Linux endpoints.

## Why KernVigil Exists

Traditional endpoint monitoring tools either require heavy self-hosted server infrastructure or force organizations to send telemetry to third-party SaaS clouds. KernVigil eliminates both:

- **Zero VPS required**: Serverless ingestion, authentication, alerting, and retention run in your own Cloudflare account.
- **Local-only administration**: The dashboard runs on `127.0.0.1:8080` and never exposes an admin UI on the public internet.
- **Privacy by architecture**: Strict schemas, local consent gates, and sanitization filters prevent collecting passwords, private messages, or unrestricted keystrokes.

## Intended Use Cases

- Enterprise Linux workstation & server fleet observability (CPU, RAM, disk, network, battery, services, package updates).
- Security signal monitoring (`sshd` authentication failures, `/etc` file integrity, `/dev/input` permissions, offline endpoint detection).
- Consent-based aggregate keyboard/mouse activity statistics and sanitized audit trails for approved browsers and terminals.
- Educational demonstrations and local keyboard diagnostics via the focus-gated **Input Lab**.

## Feature Overview

- **System & Application Health**: CPU%, memory%, swap%, temperature sensors, disk usage & I/O, network throughput, battery health, firewall & systemd service states, and allowlisted process resource usage (`*` or explicit list) with exclusions.
- **Package & Security Monitoring**: Cached security vs. general update counts (`dnf`, `apt`, `pacman`), `sshd` brute-force detection, `/etc` SHA-256 integrity checks, and scheduled offline alerts.
- **Aggregate Input Activity**: Opt-in, consent-gated keystroke counts, typing speed, mouse clicks/moves, active/idle duration, and Wayland/X11 session detection.
- **Enterprise Application Audit**: Opt-in, sanitized plain-text audit records for approved browsers (`firefox`, `chrome`, `chromium`) and terminals (`kitty`, `konsole`, `bash`, `zsh`), redacting credentials and dropping private communications.
- **Fleet Governance**: 15-minute one-time enrollment codes, public IP tracking, bulk policy/group assignment, configurable monitoring hours (`schedule`), custom retention (`telemetryDays`, `auditDays`, `keyboardDays`, `auditEventsDays`), CSV/JSON reports, and employee self-inspection (`kernvigil inspect`).

## Supported Operating Systems

| Component | Supported Platforms |
| --- | --- |
| **KernVigil Agent** | Fedora (Wayland & X11, KDE Plasma / GNOME), Ubuntu, Debian, Arch Linux (Python ≥ 3.12, systemd) |
| **KernVigil Worker** | Cloudflare Workers + D1 (SQLite) |
| **KernVigil Admin** | Linux, macOS, Windows (Node.js ≥ 22 or Docker / Docker Compose) |

## Architecture Overview & How KernVigil Works

```mermaid
flowchart LR
  Agent["KernVigil Agent (Linux systemd)\nCollects telemetry & buffers in SQLite"] -->|HTTPS + Bearer Token| Worker["KernVigil Worker (Cloudflare)\nValidates, evaluates rules, stores in D1"]
  Worker --> D1[("Cloudflare D1\nTelemetry, Alerts, Audit Logs")]
  Cron["Scheduled Cron (*/15 * * * *)"] --> Worker
  Admin["KernVigil Admin (127.0.0.1:8080)\nLocal React SPA + Proxy"] -->|HTTPS + CF Access Service Token| Worker
```

### Component Responsibilities

1. **KernVigil Agent**: Runs as an unprivileged `systemd` service (`kernvigil.service`), enforces local consent (`--keyboard-consent`, `--audit-consent`) and monitoring hours, buffers up to 500 events in SQLite during outages, and transmits batches over HTTPS.
2. **KernVigil Worker**: Validates strict Zod schemas, authenticates devices via SHA-256 token digests and admins via Cloudflare Access RS256 JWTs, evaluates detection rules, and runs scheduled retention & offline health checks.
3. **KernVigil Admin**: Runs locally on `127.0.0.1:8080` behind a local unlock code and `SameSite=Strict` cookies. Because the Worker and D1 run continuously on Cloudflare, **the local Admin dashboard does not need to remain open** for enrolled endpoints to continue reporting telemetry.

### Enrollment & Telemetry Sequence

```mermaid
sequenceDiagram
  participant Admin as KernVigil Admin (127.0.0.1:8080)
  participant Worker as KernVigil Worker (Cloudflare)
  participant D1 as Cloudflare D1
  participant Agent as KernVigil Agent (Linux)

  Admin->>Worker: POST /api/v1/admin/enrollment (CF Access JWT)
  Worker->>D1: Store SHA-256(code), 15m TTL
  Worker-->>Admin: One-time UUID enrollment code
  Agent->>Worker: POST /api/v1/enroll {code, name, os, agentVersion}
  Worker->>D1: Create endpoint + SHA-256(token)
  Worker-->>Agent: {id, token}
  loop Every policy interval
    Agent->>Worker: POST /api/v1/device/heartbeat (Bearer token)
    Worker-->>Agent: Active policy & schedule
    Agent->>Worker: POST /api/v1/device/telemetry (batched events)
    Worker->>D1: Store telemetry & evaluate alerts
  end
```

## Prerequisites

- **Worker**: A Cloudflare account, Node.js ≥ 22, and `npx wrangler`.
- **Admin**: Node.js ≥ 22 (`npm ci && npm run build`) or Docker / Docker Compose.
- **Agent**: Linux with Python ≥ 3.12, `psutil`, and `systemd`.

## Quick Start

### 1. Start KernVigil Admin (Local)

```sh
npm ci && npm run build && npm run admin
# Open http://127.0.0.1:8080
```

Or via Docker Compose (`ghcr.io/0x5t4l1n/kernvigil:v1.0.0-rc.2`):

```sh
docker compose up --build -d
```

### 2. Deploy KernVigil Worker (Cloudflare)

Use the interactive deployment wizard (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)):

```sh
python3 config/render-deployment.py --wizard
```

### 3. Enroll & Run Linux Agent

Download the one-step installer (`kernvigil-install.sh`) directly from **Setup** or **Endpoints** in the Admin panel, or install manually (see [docs/INSTALLATION.md](docs/INSTALLATION.md)):

```sh
pip install kernvigil==1.0.0rc2
kernvigil --version
kernvigil enroll --url https://<your-worker-domain>
kernvigil configure --enable system
kernvigil run
```

## Documentation

- [Installation Guide](docs/INSTALLATION.md) (Docker, Compose, RPM, DEB, Arch, Wheel, Source)
- [Cloudflare Deployment Guide](docs/DEPLOYMENT.md) (Wizard & manual setup, Access, D1, costs)
- [User Guide](docs/USER_GUIDE.md) (Setup, policies, fleet filtering, Input Lab, employee inspection)
- [Telemetry Reference](docs/TELEMETRY.md) (All 6 categories, schedules, permissions, formats)
- [Architecture](docs/ARCHITECTURE.md), [API Reference](docs/API.md), and [Threat Model](docs/THREAT_MODEL.md)
- [Privacy & Consent](PRIVACY.md), [Acceptable Use](ACCEPTABLE_USE.md), and [Security Policy](SECURITY.md)
- [Development Setup](docs/DEVELOPMENT.md), [Plugin Development](docs/PLUGIN_DEVELOPMENT.md), and [Contributing](CONTRIBUTING.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md) and [FAQ](docs/FAQ.md)

## Disclaimer

KernVigil is an open-source endpoint monitoring and security auditing framework intended for authorized enterprise environments, educational purposes, and legitimate security research. Operators are responsible for obtaining appropriate authorization, providing clear monitoring notices, and complying with applicable privacy, employment, and data protection laws. KernVigil must not be used for unauthorized surveillance, credential collection, covert monitoring, or interception of private communications. The software is provided under the MIT license, without warranty of any kind. See [DISCLAIMER.md](DISCLAIMER.md).

## Known Limitations

- Root RPM/DEB/Arch `systemd` service lifecycle testing requires a privileged target host with `systemd` running.
- Global aggregate keyboard/mouse counting on Linux requires read access to `/dev/input/event*` (`input` group).
- Browser resource attribution is per-process, not per-tab.
- Android endpoint support remains a future roadmap item ([agents/android/README.md](agents/android/README.md)).

## License, Contributors & Sponsorship

- Licensed under the [MIT License](LICENSE).
- See [CONTRIBUTORS.md](CONTRIBUTORS.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
- Support development via [.github/FUNDING.yml](.github/FUNDING.yml).
