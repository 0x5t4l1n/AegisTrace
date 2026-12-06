# Cloudflare Worker deployment

The Worker serves a versioned API and scheduled D1 maintenance. Install the [local Admin](ADMIN.md) separately.

## Local emulator

```sh
npm ci
npx wrangler d1 migrations apply kernvigil-dev --local
npx wrangler dev --ip 127.0.0.1
```

In another terminal, run `npm run build` and `KERNVIGIL_ADMIN_DEV=1 npm run admin`. Configure the local Admin with `http://127.0.0.1:8787` and blank Access fields. Use synthetic data in this mode. Bind Wrangler to loopback because local administrative requests are authorized by the development Worker configuration.

## Authorized Cloudflare test deployment

Use an organization-owned Cloudflare account and a dedicated test hostname, D1 instance and Access application. Keep the production environment separate.

1. Authenticate Wrangler and create the test database.
2. Protect the test hostname with an Access self-hosted application. Add a **Service Auth** policy that includes a dedicated service token. Add more-specific Access bypass applications for `/api/v1/device/*`, `/api/v1/enroll`, and `/health`. The Worker authenticates enrolled devices and validates enrollment approvals itself. Configure an edge rate limit for `POST /api/v1/enroll` where available.
3. Set the test D1 UUID and hostname in your shell, then render and deploy the test configuration (or run `python3 config/render-deployment.py --wizard` for the guided interactive CLI).

```sh
npx wrangler login
npx wrangler d1 create kernvigil-test
export KERNVIGIL_DEPLOY_ENV=test
export KERNVIGIL_D1_ID='<test-database-uuid>'
export KERNVIGIL_DOMAIN='<your-test-hostname>'
python3 config/render-deployment.py
npx wrangler secret put ACCESS_TEAM --env test --config wrangler.deploy.toml
npx wrangler secret put ACCESS_AUD --env test --config wrangler.deploy.toml
npx wrangler secret put ADMIN_CLIENT_IDS --env test --config wrangler.deploy.toml
npx wrangler d1 migrations apply kernvigil-test --remote --env test --config wrangler.deploy.toml
npx wrangler deploy --env test --config wrangler.deploy.toml
```

`ACCESS_TEAM` is the Access team subdomain segment, `ACCESS_AUD` is the self-hosted application's audience, and `ADMIN_CLIENT_IDS` is a comma-separated list of permitted service token client IDs. Enter the client ID and corresponding secret in local Admin. A human Access identity can be separately allowed for direct API use through `ADMIN_EMAILS`.

After deployment, verify that the wizard passes, unauthorized admin requests fail, a synthetic endpoint can enroll and submit, unsupported payloads return 400, duplicates remain idempotent, the device limiter returns 429, and revocation blocks the credential. In test D1, seed expired synthetic telemetry and a missed heartbeat, then wait for a scheduled run and verify retention and a health alert. Repeat against a second test deployment and verify that the first deployment's Access identity, endpoint token and records do not cross the boundary.

For a later explicitly approved production release, use `KERNVIGIL_DEPLOY_ENV=production`, separate production resources, and `--env production` with the database named `kernvigil`. The manual GitHub workflow uses environment reviewers, Cloudflare account credentials in repository secrets, and the D1 ID and custom domain as environment variables.

## Usage and verification

At the default system and heartbeat intervals an endpoint makes about 2,880 requests per day before retries. Device rate counters, telemetry retention, and active Admin polling contribute to usage. Queues are unnecessary for current bounded synchronous ingestion.

Run `npm run lint`, `npm run typecheck`, `npm test`, and `npx playwright test` after a dashboard build and local migration. Run `python -m unittest discover -s tests` after installing the Python package. With Wrangler running locally, `python tests/agent_roundtrip.py` exercises the native protocol against D1.

- [Cloudflare service tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)
- [Cloudflare Access JWT validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
