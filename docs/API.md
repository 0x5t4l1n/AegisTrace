# HTTP API

The unauthenticated `GET /health` returns the running contract version. The v1 schemas live in `shared/contracts.ts`. Write JSON with `Content-Type: application/json`. Device requests use `Authorization: Bearer <device credential>`.

| Method | Route | Result |
| --- | --- | --- |
| POST | /api/v1/enroll | Exchange an expiring, one-use code plus device name, OS, and agent version for an ID and credential |
| GET | /api/v1/device/policy | Read the effective server collection policy |
| POST | /api/v1/device/heartbeat | Update liveness with `agentVersion` and retrieve policy |
| POST | /api/v1/device/telemetry | Submit `events` with stable UUIDs and receive accepted and filtered counts |

Administrators use Cloudflare Access for all routes under `/api/v1/admin/`. Writes must include the dashboard origin.

- Read `ready` to verify D1 initialization, or read `overview`, `endpoints`, `endpoints/:id`, `events`, `alerts`, `rules`, `policies`, `groups`, `reports`, `audit`, `settings`, or `configuration`.
- POST `enrollment` with `policyId` and optional approved device `name` to create a code.
- POST `groups` with `name`, or `policies` with `name` and a strict policy `body`.
- PATCH `endpoints/:id` with `policyId` and nullable `groupId`.
- POST `endpoints/:id/rotate`, `endpoints/:id/revoke`, or `endpoints/:id/remove`.
- PATCH `events/:id` with `status` set to `new`, `investigating` or `closed`. Alert statuses at `alerts/:id` are `open`, `acknowledged` and `resolved`.
- PATCH `rules/:id` with boolean `enabled` and an optional numeric or null `threshold` for authentication failures, pending security updates and resource pressure, or `settings` with `telemetryDays` and `auditDays` between 1 and 365.

Operational lists return the latest 200 records. Endpoint detail fetches bounded history per category.

Use the optional `q` query on `events` to search endpoint names, investigation status, and evidence.
