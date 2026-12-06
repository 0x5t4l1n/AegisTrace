# AegisTrace

**Observe. Analyze. Defend.**

AegisTrace is a self-hosted Linux endpoint security and monitoring framework. Organizations operate their own Cloudflare deployment and enroll only approved devices.

| Component | Runs on | Start |
| --- | --- | --- |
| **AegisTrace Admin** | Administrator's workstation | `npm ci && npm run build && npm run admin`, then open http://127.0.0.1:8080 |
| **AegisTrace Worker** | Cloudflare Workers with D1 | Follow the [Worker deployment guide](docs/DEPLOYMENT.md), or use Wrangler on loopback |
| **AegisTrace Agent** | Enrolled Linux endpoint | Install and enroll the [Linux package](docs/INSTALLATION.md), then enable its systemd service |

The local dashboard can close while authorized endpoints continue sending telemetry. It requires no VPS or developer-operated service. To run Admin in a container, use `docker compose up --build -d`.

- [Administrator installation and setup](docs/ADMIN.md)
- [Architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [privacy and telemetry](docs/PRIVACY.md)
- [API reference](docs/API.md) and [troubleshooting](docs/TROUBLESHOOTING.md)
- [Extension development](plugins/README.md) and [managed Android roadmap](agents/android/README.md)
- [Release candidate notes (v1.0.0-rc.1)](docs/RELEASE-1.0.0-rc.1.md), [contributing](CONTRIBUTING.md), and [contributors](CONTRIBUTORS.md)

AegisTrace is licensed under the [MIT license](LICENSE).
