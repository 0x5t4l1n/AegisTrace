# Architecture

**Admin** binds to `127.0.0.1:8080` directly or through the loopback-only Compose port mapping. Its built frontend calls a same-origin proxy. A local unlock code grants a short-lived browser session. The server adds Access credentials to requests to the configured Worker. It does not follow redirects or expose the client secret to the browser after setup.

**Worker** exposes the versioned API and scheduled jobs. Administration uses an Access assertion verified against the configured issuer, audience and actor allowlist. Device bearer credentials are scoped to one endpoint. D1 stores credential digests, enrollment approvals, policies, telemetry, alerts and audit logs. Each organization owns its Worker, Access application and D1 instance.

**Agent** is managed independently by an unprivileged systemd unit. It checks a strict data-only policy before collection, stores bounded offline telemetry in SQLite and uploads with stable event IDs. The Worker validates and authorizes submissions independently. A background service started by the local administrator can continue while the Admin dashboard or agent status window is closed.

The Worker handles small batches synchronously. Cron enforces configured retention and creates deterministic missed-heartbeat alerts. The local Admin polls for updates and uses historical system observations to calculate throughput between counter samples. The demo page has synthetic records and cannot send them upstream.
