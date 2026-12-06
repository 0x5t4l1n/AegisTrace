# Managed Android roadmap

A future Android Enterprise agent can reuse the v1 identity, approval, heartbeat and collection contracts in `shared/contracts.ts`. An Android implementation should first establish organization-owned or managed-profile enrollment, then use supported APIs to collect only approved managed-device attributes. Add new schema variants for platform-specific data instead of assuming access to Linux system interfaces. Managed visibility and process inventory depend on Android's profile and ownership model. This release ships no Android agent.
