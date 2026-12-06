# AegisTrace Admin

## Native installation

Install Node.js 24, check out the release, and run:

```sh
npm ci
npm run build
npm run admin
```

Open http://127.0.0.1:8080. The state directory defaults to `~/.config/aegistrace-admin`. On first run, open its owner-only `unlock` file locally and enter that code in the wizard. The Admin session expires after eight hours. Restarting Admin clears active browser sessions. The unlock code remains valid until the local owner replaces it while Admin is stopped.

Choose a Worker HTTPS origin, enter an organization-issued Cloudflare Access Service Token, then select **Test and save connection**. The wizard checks the contract version, authorization and D1 readiness before saving. Continue with retention, collection categories, process names, and an endpoint name. Use the resulting one-time enrollment code on the endpoint.

The server keeps the Access client secret in an owner-only connection file. Give each operator or workstation its own Access token if individual audit attribution is required. A token shared by operators appears as one service identity in the audit log.

## Container installation

From this checkout, run `docker compose up --build -d`. The local named volume persists the unlock code and connection configuration. Retrieve the unlock code in your own terminal:

```sh
docker compose exec -T admin /usr/local/bin/node -p "require('node:fs').readFileSync('/state/unlock','utf8')"
```

The Compose port mapping binds only to IPv4 loopback. The container runs as a non-root user on an unprivileged port. Keep the named volume private. After an authorized GHCR release publishes, the same image can be pulled from `ghcr.io/0x5t4l1n/aegistrace:latest` or by its version tag. Running the Admin is optional after endpoint enrollment.
