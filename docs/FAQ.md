# Frequently Asked Questions (FAQ)

### Does the Admin panel need to stay open for endpoints to be monitored?
No. Enrolled Linux endpoints send telemetry directly to your Cloudflare Worker and D1 database. You only open `http://127.0.0.1:8080` when you want to view dashboards, manage policies, or triage alerts.

### Does KernVigil record passwords or typed messages?
No. System-wide input monitoring collects only aggregate counts (keystrokes, keys/min, mouse clicks/moves, active/idle seconds) after explicit consent. Individual key presses and words are visible **only** inside the focused, local-only **Input Lab** and are never stored or transmitted. Application audit records are sanitized and exclude credentials and private communications.

### Why does Keyboard Activity show 0 keystrokes on Fedora?
On Linux, `/dev/input/event*` devices are readable only by `root` and the `input` group. Ensure the user running `kernvigil run` is in the `input` group (`sudo usermod -aG input <user>`) and restart the session/service.

### How do I update from AegisTrace to KernVigil?
Install the `kernvigil` package (`pip install kernvigil` or native RPM/DEB), copy or re-enroll your endpoint state into `/var/lib/kernvigil` (or `~/.local/share/kernvigil`), and enable `kernvigil.service` while disabling `aegistrace.service`.

### Can I run Admin on a different localhost port?
Yes. Set `KERNVIGIL_ADMIN_PORT=9090` before starting `npm run admin` or in `compose.yml`.
