import type {Event} from '../shared/contracts.ts'

export const rules = {
  authentication_failures: ['high', 'Repeated authentication failures', 'Review host authentication logs and verify affected accounts.', 5],
  privilege_change: ['high', 'Monitored privilege settings changed', 'Compare the change with the approved administration record.', 1],
  service_change: ['medium', 'Monitored service configuration changed', 'Verify the unit file against the approved configuration.', 1],
  security_updates: ['medium', 'Security updates are available', 'Review the distribution advisories and schedule patching.', 1],
  resource_pressure: ['medium', 'Resource utilization exceeded its threshold', 'Review resource trends and verify workload capacity.', 1],
  integrity_change: ['high', 'A monitored system file changed', 'Compare the file with a trusted baseline and verify recent changes.', 1],
  input_permissions: ['high', 'Input device grants access to other users', 'Review device permissions and local udev rules.', 1],
  health_failure: ['medium', 'Endpoint health check failed', 'Inspect local diagnostics and systemd logs.', 1],
  policy_change: ['medium', 'Endpoint collection policy changed', 'Review related policy edits and endpoint assignments in the audit log.', 1],
} as const

export function evaluate(event: Event) {
  const candidate = observe(event)
  if (!candidate) return
  if (candidate.value >= candidate.defaultThreshold) return {id:candidate.id,evidence:candidate.evidence}
}

export function observe(event: Event) {
  if (event.category === 'security') {
    const {signal, count} = event.data
    if (signal !== 'suspend_resume') return {
      id:signal,evidence:event.data,value:count,defaultThreshold:rules[signal][3]
    }
  }
  if (event.category === 'system') {
    return {id:'resource_pressure' as const,evidence:{cpu:event.data.cpu,memory:event.data.memory},
      value:Math.max(event.data.cpu,event.data.memory),defaultThreshold:95}
  }
  if (event.category === 'packages' && event.data.part === 1 && event.data.securityUpdates !== null) {
    return {id:'security_updates' as const,evidence:{count:event.data.securityUpdates},
      value:event.data.securityUpdates,defaultThreshold:rules.security_updates[3]}
  }
}
