import {z} from 'zod'

export const version = 1
const label = z.string().trim().min(1).max(160)
const count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER)
const percent = z.number().min(0).max(100)
const interval = (min: number) => z.number().int().min(min).max(604800)
export const policy = z.strictObject({
  heartbeat: interval(60), system: interval(60), processes: interval(300), packages: interval(3600),
  keyboard: interval(60).optional(),
  applicationAudit: interval(60).optional(),
  enabled: z.array(z.enum(['system','processes','packages','security','keyboard_activity','application_audit'])).max(6),
  applications: z.array(label).max(100),
  excludedApplications: z.array(label).max(100).optional(),
  schedule: z.strictObject({
    startHour: z.number().int().min(0).max(23),
    endHour: z.number().int().min(0).max(23),
    timezone: label.optional(),
  }).optional(),
})
export const defaultPolicy = {heartbeat:60,system:60,processes:300,packages:86400,enabled:['system'],applications:[]}
export const enroll = z.strictObject({code:z.uuid(), name:label, os:label, agentVersion:label})
const disk = z.strictObject({mount:label,total:count,used:count})
const service = z.strictObject({name:label,state:label})
export const signalNames = ['authentication_failures','privilege_change','service_change','security_updates','resource_pressure','integrity_change','input_permissions','health_failure','policy_change','suspend_resume'] as const
const base = {id:z.uuid(), at:z.iso.datetime(), version:z.literal(version)}
export const event = z.discriminatedUnion('category', [
  z.strictObject({...base, category:z.literal('system'), data:z.strictObject({
    kernel:label, cpuModel:label, cpu:percent, temperature:z.number().min(-50).max(200).nullable(),
    memory:percent, swap:percent, disks:z.array(disk).max(32), readBytes:count, writeBytes:count,
    sentBytes:count, receivedBytes:count, uptime:count,
    battery:z.strictObject({percent,charging:z.boolean(),health:percent.nullable()}).nullable(),
    firewall:z.enum(['active','inactive','unavailable']), services:z.array(service).max(32),
  })}),
  z.strictObject({...base, category:z.literal('processes'), data:z.array(z.strictObject({
    name:label,pid:count,executable:label.nullable(),state:label,cpu:z.number().min(0).max(100000),memory:percent,service:z.enum(['active','inactive','unavailable']),activeSeconds:count.optional()
  })).max(100)}),
  z.strictObject({...base, category:z.literal('packages'), data:z.strictObject({
    items:z.array(z.strictObject({name:label,version:label})).max(250),
    part:z.number().int().min(1).max(100),parts:z.number().int().min(1).max(100),securityUpdates:count.nullable(), availableUpdates:count.nullable().optional()
  }).refine(data=>data.part<=data.parts)}),
  z.strictObject({...base, category:z.literal('security'), data:z.strictObject({
    signal:z.enum(signalNames), count, subject:label.optional()
  })}),
  z.strictObject({...base, category:z.literal('keyboard_activity'), data:z.strictObject({
    keystrokes:count, typingFrequency:z.number().min(0).max(10000),
    mouseClicks:count.optional(), mouseMoves:count.optional(),
    activeSeconds:count, idleSeconds:count, windowSeconds:count,
    sessionType:z.enum(['wayland','x11','tty','unknown']).optional(),
  })}),
  z.strictObject({...base, category:z.literal('application_audit'), data:z.array(z.strictObject({
    application:z.enum(['firefox','chrome','chromium','kitty','konsole','bash','zsh']),
    kind:z.enum(['command','session','domain']),
    summary:label,
    durationSeconds:count.optional(),
  })).min(1).max(50)})
])
export const topicFor = (signal: typeof signalNames[number]) =>
  signal === 'security_updates' ? 'packages' : signal === 'suspend_resume' ? 'system' : 'security'
export const batch = z.strictObject({events:z.array(event).min(1).max(20)})
export type Event = z.infer<typeof event>
