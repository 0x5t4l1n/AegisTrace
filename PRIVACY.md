# Privacy and Telemetry

KernVigil enforces data minimization and explicit local consent across all three components.

- **Explicit authorization and consent**: Both `keyboard_activity` (`--keyboard-consent`) and `application_audit` (`--audit-consent`) require explicit local confirmation on the endpoint before collection begins, even if enabled in an organizational policy.
- **Collected telemetry**: System health (`cpu`, `memory`, `swap`, `temperature`, `disks`, `network`, `battery`, `uptime`, `firewall`, `services`), allowlisted process metadata, installed package inventory and update summaries, security signals, aggregate keyboard/mouse activity counts, and sanitized plain-text audit records for approved browsers and terminals (`firefox`, `chrome`, `chromium`, `kitty`, `konsole`, `bash`, `zsh`).
- **Excluded information**: Passwords, authentication tokens, private communications, screenshots, cursor coordinates, and unrestricted raw keyboard input are never collected or transmitted.
- **Employee visibility & revocation**: Employees can inspect their active policy, consent flags, schedule state, and sample telemetry anytime via `kernvigil inspect` or **My Telemetry** in `kernvigil window`, and revoke consent via `--revoke-keyboard-consent` / `--revoke-audit-consent`.

See [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/TELEMETRY.md](docs/TELEMETRY.md) for the complete field-level specification.
