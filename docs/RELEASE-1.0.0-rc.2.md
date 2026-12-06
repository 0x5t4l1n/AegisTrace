# KernVigil v1.0.0-rc.2 Release Candidate Notes

KernVigil (*Vigilance at the Core.*) is the rebranded successor to AegisTrace, introducing enterprise application auditing, Wayland/X11 aggregate input activity, monitoring schedules, application exclusions, employee self-inspection, and a fleet-scale administration console.

## Highlights

- **Complete Rebrand**: Renamed CLI (`kernvigil`), Python package (`kernvigil`), systemd unit (`kernvigil.service`), Docker image (`ghcr.io/0x5t4l1n/kernvigil`), and Cloudflare deployment (`kernvigil.0d4y.dev`).
- **Enterprise Application Audit**: Sanitized plain-text audit records for approved browsers and terminals (`firefox`, `chrome`, `chromium`, `kitty`, `konsole`, `bash`, `zsh`) gated by `--audit-consent`.
- **Company-Managed Controls**: Configurable monitoring hours (`schedule`), `excludedApplications`, per-endpoint public IP tracking, plain-English policy summaries, bulk endpoint assignment, and employee self-inspection (`kernvigil inspect`).
- **Interactive Input Lab**: Focus-gated, local-only keyboard diagnostics with live key press/release logs, completed word display, and animated keyboard feedback.

## Known Limitations

- Root RPM/DEB/Arch `systemd` service lifecycle validation must be completed on an authorized target Linux host.
- Global aggregate input counting requires `/dev/input/event*` read permission (`input` group).
