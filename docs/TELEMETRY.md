# Telemetry Reference

KernVigil collects only structured, schema-validated telemetry defined in `shared/contracts.ts`.

## Categories Overview

| Category | Interval (min) | Consent / Policy | Retention Setting |
| --- | --- | --- | --- |
| `system` | 60s | Policy `enabled` | `telemetryDays` (default 30) |
| `processes` | 300s | Policy `enabled` + `applications` + `excludedApplications` | `telemetryDays` (default 30) |
| `packages` | 3600s | Policy `enabled` | `telemetryDays` (default 30) |
| `security` | 300s | Policy `enabled` + local `paths` | `telemetryDays` (default 30) |
| `keyboard_activity` | 60s | Policy `enabled` + `--keyboard-consent` | `keyboardDays` (default 30) |
| `application_audit` | 60s | Policy `enabled` + `--audit-consent` | `auditEventsDays` (default 30) |

## Category Details

### 1. System Health (`system`)
- **Collected**: `kernel`, `cpuModel`, `cpu` (%), `temperature` (°C, nullable), `memory` (%), `swap` (%), `disks` (`mount`, `total`, `used`), `readBytes`, `writeBytes`, `sentBytes`, `receivedBytes`, `uptime`, `battery` (`percent`, `charging`, `health`), `firewall` (`active` | `inactive` | `unavailable`), and selected `services` (`auditd`, `sshd`, `firewalld`, `ufw`, `systemd-journald`).
- **Why**: Detect resource pressure, disk exhaustion, firewall deactivation, and service failures.
- **Permissions**: Unprivileged user; sensor/firewall visibility depends on OS configuration.

### 2. Running Processes & Applications (`processes`)
- **Collected**: `name`, `pid`, `executable`, `state`, `cpu`, `memory`, `service` (`active` | `inactive` | `unavailable`), `activeSeconds`.
- **Configuration**: Specify exact names in `applications` (e.g., `["firefox", "code"]`) or `["*"]` for top 100 processes. Any name in `excludedApplications` is never collected or accepted.
- **Excluded**: Command-line arguments, environment variables, and window titles.

### 3. Packages (`packages`)
- **Collected**: Installed package `name` and `version` (up to 250 items per part), `availableUpdates`, and `securityUpdates` (`null` when distribution metadata is unavailable).
- **Supported**: Fedora (`dnf`), Ubuntu/Debian (`apt`), Arch Linux (`pacman`).

### 4. Security Events (`security`)
- **Signals**: `authentication_failures` (`sshd` via `journalctl`), `privilege_change` / `service_change` / `integrity_change` (SHA-256 of approved `/etc` paths), `input_permissions` (world-accessible `/dev/input/event*`), `health_failure`, `policy_change`, `suspend_resume`.

### 5. Aggregate Keyboard & Mouse Activity (`keyboard_activity`)
- **Collected**: `keystrokes`, `typingFrequency` (keys/min), `mouseClicks`, `mouseMoves`, `activeSeconds`, `idleSeconds`, `windowSeconds`, `sessionType` (`wayland` | `x11` | `tty` | `unknown`).
- **Permissions**: Requires explicit `--keyboard-consent` and read access to `/dev/input/event*` (`input` group on Linux).
- **Excluded**: Key codes, typed characters, words, and cursor coordinates are never read, stored, or transmitted.

### 6. Enterprise Application Audit (`application_audit`)
- **Difference from system-wide monitoring**: Restricted exclusively to approved browsers and terminals (`firefox`, `chrome`, `chromium`, `kitty`, `konsole`, `bash`, `zsh`) and gated by `--audit-consent`.
- **Collected**: Sanitized plain-text `summary`, `application`, `kind` (`command` | `session` | `domain`), and `durationSeconds`.
- **Sanitization**: Strips URL query/fragment parameters, redacts inline secrets, and drops lines matching passwords, tokens, auth domains, or private messaging services.
