# Contributing

Use a feature branch and keep changes scoped to the affected component. Preserve the MIT license and contributor attribution. Test against a loopback Wrangler instance and synthetic data. Ask for explicit authorization before using any shared Cloudflare environment or endpoint.

Use `npm run lint`, `npm run typecheck`, `npm test`, and `npx playwright test` for the Worker and Admin. On Python 3.12+, install the agent in a virtual environment, run `ruff check` and `python -m unittest discover -s tests`. Apply local D1 migrations before the browser tests. See the [extension guide](plugins/README.md) for telemetry and plugin changes. Report vulnerabilities using [SECURITY.md](SECURITY.md).
