# Developing AegisTrace extensions

Version 1 contracts are in [shared/extensions.ts](../shared/extensions.ts), [shared/contracts.ts](../shared/contracts.ts), and [collectors/interface.py](../collectors/interface.py). Extensions are registered in source and deployed by the organization.

- **Collectors** implement a v1 collector for an existing category or propose a new versioned schema and policy option. Separate privileged telemetry into an explicitly approved collector and test what happens when the service account cannot read the source.
- **Detection rules** operate on validated observations and return a numeric observation, a default threshold, and minimum evidence. Seed rule IDs and schema changes using a versioned migration. Write threshold tests using synthetic events.
- **Reports** receive aggregate counts and can return an output with a media type. The local dashboard's CSV export uses the approved aggregate categories and excludes per-device event data.
- **Alert integrations** take committed alerts without raw telemetry or enrollment material. Use alert IDs for idempotent delivery. Deliver external notifications only to organization-approved destinations, with explicitly configured credentials.
- **Endpoint platforms** implement versioned enrollment, policy validation, buffering, and authenticated submission. Collect only through the OS interfaces allowed for the declared deployment and ownership model.

Extensions do not run automatically from received policies. Their deployment requires a reviewed source or package release. Test changes in an isolated account with synthetic fixtures, and add privacy tests for any new fields.
