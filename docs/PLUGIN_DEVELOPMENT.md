# Plugin and Extension Development

KernVigil defines versioned TypeScript interfaces in `shared/extensions.ts` and Python collector interfaces in `collectors/interface.py`:

- `CollectorV1<C>`: Telemetry collectors returning validated category payloads.
- `DetectionV1`: Stateless detection rules returning threshold values and structured evidence.
- `ReportGeneratorV1`: Aggregate report formatters (e.g., CSV, JSON).
- `AlertIntegrationV1`: Outbound alert delivery adapters.
- `EndpointPlatformV1`: Platform-specific collector bundles.

See [plugins/README.md](../plugins/README.md) and [shared/extensions.ts](../shared/extensions.ts) for guidelines on privacy-preserving extension design.
