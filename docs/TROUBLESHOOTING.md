# Troubleshooting

- **Admin does not open.** Build the frontend, check that the Admin server is running, and use exactly `http://127.0.0.1:8080`. For containers, check the health status and loopback port mapping.
- **Local unlock fails.** Use the unlock file from the current Admin state directory. A fresh volume has a different code.
- **Worker health passes but authorization fails.** Check the Access Service Auth inclusion, Worker audience, and `ADMIN_CLIENT_IDS`. For test environments use the corresponding token and Access application.
- **Worker reports D1 unavailable.** Confirm that the selected Worker environment binds the intended D1 instance and has all migrations applied.
- **Agent stops syncing.** Review `aegistrace status`, `aegistrace diagnose`, and whether the endpoint is revoked. The service buffers approved observations only after it has received a valid policy. Verify DNS, TLS and the Worker origin.
- **Process or update data is missing.** Use exact allowlisted names and review collector availability. Package managers use their existing local metadata. An unsupported or insufficient security advisory source is displayed as unavailable.
- **Package removal leaves state.** Disable or revoke the agent first. Package removal preserves its state directory; see [Linux uninstallation](INSTALLATION.md) for optional local erasure.
