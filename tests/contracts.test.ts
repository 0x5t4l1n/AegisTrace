import {test} from 'node:test'
import assert from 'node:assert/strict'
import {batch, defaultPolicy, event, policy, topicFor} from '../shared/contracts.ts'
import {evaluate} from '../rules/index.ts'
import worker from '../worker/index.ts'

const observation={id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'security',data:{signal:'authentication_failures',count:5}}
const systemMetric={
  id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'system',
  data:{kernel:'6.8.0',cpuModel:'Test CPU',cpu:96,temperature:null,memory:40,swap:0,disks:[],readBytes:0,writeBytes:0,sentBytes:0,receivedBytes:0,uptime:120,battery:null,firewall:'active',services:[]}
}

test('strict contract rejects extra fields at every level',()=>{
  assert(batch.safeParse({events:[observation]}).success)
  assert(!batch.safeParse({events:[{...observation,rawInput:'test'}]}).success)
  assert(!batch.safeParse({events:[{...observation,data:{...observation.data,commandLine:'test'}}]}).success)
  assert(!batch.safeParse({events:[{...systemMetric,data:{...systemMetric.data,screenshot:'base64'}}]}).success)
  assert(!policy.safeParse({...defaultPolicy,command:'test'}).success)
})
test('validates all telemetry categories and package part bounds',()=>{
  assert(event.safeParse(systemMetric).success)
  assert(event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'processes',data:[{name:'firefox',pid:123,executable:'firefox',state:'running',cpu:12.5,memory:4.2,service:'unavailable',activeSeconds:600}]}).success)
  assert(event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'packages',data:{items:[{name:'openssl',version:'3.0'}],part:1,parts:2,securityUpdates:1,availableUpdates:3}}).success)
  assert(!event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'packages',data:{items:[],part:3,parts:2,securityUpdates:null}}).success)
  assert(event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'keyboard_activity',data:{keystrokes:120,typingFrequency:60,mouseClicks:14,mouseMoves:42,activeSeconds:45,idleSeconds:15,windowSeconds:60,sessionType:'wayland'}}).success)
  assert(event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'application_audit',data:[{application:'bash',kind:'command',summary:'git status'},{application:'firefox',kind:'session',summary:'Active firefox session',durationSeconds:120}]}).success)
  assert(!event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'application_audit',data:[{application:'signal',kind:'command',summary:'private message'}]}).success)
  assert(policy.safeParse({...defaultPolicy,excludedApplications:['keepassxc'],schedule:{startHour:9,endHour:18}}).success)
  assert(!event.safeParse({id:crypto.randomUUID(),at:new Date().toISOString(),version:1,category:'keyboard_activity',data:{keystrokes:1,typingFrequency:1,activeSeconds:1,idleSeconds:59,windowSeconds:60,characters:'secret'}}).success)
  assert.equal(topicFor('security_updates'),'packages')
  assert.equal(topicFor('suspend_resume'),'system')
  assert.equal(topicFor('integrity_change'),'security')
})
test('stable rule thresholds',()=>{
  assert.equal(evaluate(event.parse(observation))?.id,'authentication_failures')
  assert.equal(evaluate(event.parse({...observation,data:{...observation.data,count:4}})),undefined)
  assert.equal(evaluate(event.parse(systemMetric))?.id,'resource_pressure')
  assert.equal(evaluate(event.parse({...systemMetric,data:{...systemMetric.data,cpu:50}})),undefined)
})
test('production is API-only and separates Access from device authentication',async()=>{
  const env={APP_ENV:'production',ACCESS_AUD:'aud',ACCESS_TEAM:'team',ADMIN_EMAILS:'a@example.test'} as Parameters<typeof worker.fetch>[1]
  assert.equal((await worker.fetch(new Request('http://example.test/health'),env)).status,403)
  assert.equal((await worker.fetch(new Request('https://example.test/health'),env)).status,200)
  assert.equal((await worker.fetch(new Request('https://example.test/'),env)).status,404)
  for(const route of ['/api/v1/admin/endpoints','/api/v1/device/policy']){
    const response=await worker.fetch(new Request('https://example.test'+route),env)
    assert.equal(response.status,401)
  }
  const crossOrigin=await worker.fetch(new Request('https://example.test/api/v1/admin/groups',{method:'POST',headers:{Origin:'https://evil.test'}}),env)
  assert.equal(crossOrigin.status,403)
  const badContentType=await worker.fetch(new Request('https://example.test/api/v1/enroll',{method:'POST',headers:{'Content-Type':'text/plain'},body:'{}'}),env)
  assert.equal(badContentType.status,415)
  const oversized=await worker.fetch(new Request('https://example.test/api/v1/enroll',{method:'POST',headers:{'Content-Type':'application/json'},body:'x'.repeat(270000)}),env)
  assert.equal(oversized.status,413)
  const malformedBearer=await worker.fetch(new Request('https://example.test/api/v1/device/policy',{headers:{Authorization:'Bearer invalid'}}),env)
  assert.equal(malformedBearer.status,401)
})
