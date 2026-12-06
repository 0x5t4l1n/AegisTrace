# AegisTrace v1.0.0-rc.1 Release Candidate Notes

AegisTrace is a self-hosted Linux endpoint security and telemetry platform composed of three independent components:
- **AegisTrace Admin** (`http://127.0.0.1:8080`): Local-only administration console and SPA.
- **AegisTrace Worker**: Cloudflare Workers API and D1 storage protected by Cloudflare Access and per-device bearer credentials.
- **AegisTrace Agent**: Unprivileged Linux endpoint daemon (`aegistrace.service`) with bounded SQLite offline buffering.

## Highlights

- **Guided Cloudflare Deployment Wizard**: `python3 config/render-deployment.py --wizard` walks through Wrangler authentication, D1 creation, `wrangler.deploy.toml` rendering, Access secret setup, remote migrations, deployment, and `/health` verification with explicit confirmation prompts.
- **Security Hardening**: Configurable `AEGIS_ADMIN_PORT` with strict `127.0.0.1`/`localhost` `Host` and `Origin` validation, `HttpOnly; SameSite=Strict` cookies, SHA-256 credential digests, strict Zod schemas (`z.strictObject`), and bounded D1 retention deletes (`LIMIT 5000`).
- **Telemetry & Collectors**: Multi-cycle process CPU caching with PID-reuse cleanup, `0.1s` first-sample system CPU measurement, per-event fallback on `400`/`413`/`415` batch errors, and distribution-specific update metadata for `apt` (Debian/Ubuntu), `dnf` (Fedora), and `pacman` (Arch).
- **Dashboard Usability**: Endpoint filtering, security alert filtering, aggregate CSV and JSON report exports, and isolated Demo / Input Lab views.

## Known Limitations & Pre-Release Verification

- **Cloudflare Test Deployment**: Requires an organization-owned Cloudflare account (`npx wrangler login`) to run remote D1 migrations, Access JWT verification, and cron tests.
- **Container Image & Trivy Scan**: Built and scanned via GitHub Actions (`.github/workflows/admin-image.yml`); requires a Docker/Podman daemon and `trivy` locally.
- **Native Package & Systemd Lifecycle**: DEB, RPM, wheel, and sdist artifacts build cleanly; root installation, systemd startup/restart/reboot, and multi-distro runtime validation must be completed on target test VMs before promoting from `v1.0.0-rc.1` to `v1.0.0`.
