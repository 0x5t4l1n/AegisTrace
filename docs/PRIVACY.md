# Privacy and telemetry

| Category | Transmitted data |
| --- | --- |
| Enrollment and health | Device name, distribution, agent version and last contact |
| System | Kernel, CPU model and utilization, available temperatures, memory, swap, disk utilization and counters, aggregate network counters, battery, uptime, firewall and selected service states |
| Processes | Allowlisted names, PIDs, executable basenames, process and service state, CPU and memory utilization |
| Packages | Installed package names and versions, and available update summaries when metadata exists |
| Security | Counts and limited subjects for approved signals. File fingerprints stay local and the event carries the approved system path |

Collection requires both an organizational policy and the locally approved categories. Configure exact process names for your deployment, such as `firefox`, `chrome`, `code`, or the installed Teams client's process name. Browser-hosted applications appear under the allowlisted browser process. The agent cannot attribute browser resource use to individual tabs.

Collectors do not read screenshots, private messages, process arguments or environments, input-device contents or browser history. The Input Lab uses focused, in-memory keyboard observations and does not transmit them. The unprivileged agent may have limited journal, firewall, process or sensor visibility.

The SQLite buffer holds up to 500 events and discards events older than seven days when flushing. The default cloud retention is 30 days for telemetry and associated alerts and 90 days for audit logs. Removing an endpoint deletes its linked observations and alerts. Audit logs remain until their configured retention expires.
