# Development Setup

## Repository Structure

- `agents/linux/kernvigil/`: Linux agent CLI, daemon loop, SQLite offline buffer, and Tkinter window.
- `collectors/`: Modular telemetry collectors (`system`, `processes`, `packages`, `security`, `keyboard_activity`, `application_audit`).
- `worker/`: Cloudflare Worker API (`Hono`, `jose`, `zod`) and scheduled cron handler.
- `rules/`: Detection rule definitions and threshold evaluation.
- `shared/`: Strict Zod contracts (`contracts.ts`) and versioned extension interfaces (`extensions.ts`).
- `migrations/`: Cloudflare D1 SQLite schema migrations (`0001`–`0007`).
- `admin/`: Localhost-only Node.js Admin proxy (`server.mjs`).
- `dashboard/`: React 19 + Vite + Recharts SPA.
- `packaging/`: Native DEB, RPM, Arch `PKGBUILD`, and systemd unit files.
- `tests/`: Python `unittest`, Node `contracts.test.ts`, and Playwright E2E `browser.spec.ts`.

## Local Development Commands

```sh
# Install JS dependencies & build dashboard
npm ci
npm run build

# Install Python agent in editable mode
python3 -m venv .venv
.venv/bin/pip install -e .

# Apply local D1 migrations & start local Worker
npx wrangler d1 migrations apply kernvigil-dev --local
npx wrangler dev --ip 127.0.0.1 --port 8787

# Start local Admin in dev mode
KERNVIGIL_ADMIN_DEV=1 npm run admin
```

## Testing

```sh
npm run typecheck
npm run lint
npm test
.venv/bin/python -m unittest discover -s tests -v
NO_PROXY=127.0.0.1,localhost npx playwright test
```
