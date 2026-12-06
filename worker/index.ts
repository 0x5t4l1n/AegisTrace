import {Hono} from 'hono'
import {createRemoteJWKSet, jwtVerify} from 'jose'
import {z} from 'zod'
import {batch, enroll, policy, topicFor, version} from '../shared/contracts.ts'
import {observe, rules} from '../rules/index.ts'

type Env = {DB:D1Database,APP_ENV:string,ACCESS_TEAM?:string,ACCESS_AUD?:string,ADMIN_EMAILS?:string,ADMIN_CLIENT_IDS?:string}
const app = new Hono<{Bindings:Env,Variables:{actor:string,device:string}}>()
const now = () => Math.floor(Date.now()/1000)
const clientIp = (req: Request) => (req.headers.get('CF-Connecting-IP') ?? req.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ?? '127.0.0.1').slice(0, 64)
const digest = async (input:string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(input))), byte=>byte.toString(16).padStart(2,'0')).join('')
const key = () => crypto.randomUUID()+crypto.randomUUID()
const subject = z.string().trim().min(1).max(100)
const ver = z.strictObject({agentVersion:subject})
const jwtKeys = new Map<string, ReturnType<typeof createRemoteJWKSet>>()

app.use('*',async (c,next)=>{
  if(c.env.APP_ENV==='production'&&new URL(c.req.url).protocol!=='https:') return c.text('HTTPS required',403)
  await next()
  if(c.env.APP_ENV==='production') c.header('Strict-Transport-Security','max-age=31536000')
  c.header('Cache-Control','no-store')
  c.header('X-Content-Type-Options','nosniff')
  c.header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
  c.header('Referrer-Policy','no-referrer')
})
app.onError((error,c)=>{
  if (error instanceof HTTPError) return c.json({error:error.message}, error.status)
  return c.json({error:'Request failed'},500)
})
class HTTPError extends Error {
  readonly status:400|403|404|409|413|415|429
  constructor(message:string, status:HTTPError["status"]=400){
    super(message)
    this.status=status
  }
}
async function parse<T>(req:Request,schema:z.ZodType<T>):Promise<T>{
  if (!req.headers.get('content-type')?.startsWith('application/json')) throw new HTTPError('Expected JSON',415)
  const stream=req.body?.getReader()
  if (!stream) throw new HTTPError('Missing body')
  let bytes=0
  const decoder=new TextDecoder('utf-8',{fatal:true})
  let body=''
  try {
    for (;;) {
      const {done,value}=await stream.read()
      if(done) break
      bytes += value.byteLength
      if(bytes>262144) throw new HTTPError('Payload too large',413)
      body+=decoder.decode(value,{stream:true})
    }
    body+=decoder.decode()
    const result=schema.safeParse(JSON.parse(body))
    if(result.success) return result.data
  } catch(error) {
    if(error instanceof HTTPError) throw error
  } finally { await stream.cancel().catch(()=>{}) }
  throw new HTTPError('Invalid request schema')
}

app.get('/health',c=>c.json({status:'ok',version}))
app.post('/api/v1/enroll',async c=>{
  const data=await parse(c.req.raw,enroll)
  const db=c.env.DB
  const code=await digest(data.code)
  const id=crypto.randomUUID()
  const token=key()
  const tokenHash=await digest(token)
  const ts=now()
  const ip=clientIp(c.req.raw)
  const write=await db.batch([
    db.prepare('UPDATE enrollment_codes SET used_by=? WHERE digest=? AND used_by IS NULL AND expires>=?').bind(id,code,ts),
    db.prepare('INSERT INTO endpoints(id,name,os,agent_version,last_seen,policy_id,public_ip) SELECT ?,COALESCE(device_name,?),?,?,?,policy_id,? FROM enrollment_codes WHERE digest=? AND used_by=?').bind(id,data.name,data.os,data.agentVersion,ts,ip,code,id),
    db.prepare('INSERT INTO device_credentials SELECT ?,id FROM endpoints WHERE id=?').bind(tokenHash,id),
    db.prepare("INSERT INTO audit_logs SELECT ?,id,'enroll',id,? FROM endpoints WHERE id=?").bind(crypto.randomUUID(),ts,id)
  ])
  if(!write[0].meta.changes) return c.json({error:'Enrollment approval is invalid or expired'},403)
  return c.json({id,token},201)
})

app.use('/api/v1/device/*',async(c,next)=>{
  const match=c.req.header('Authorization')?.match(/^Bearer ([a-f0-9-]{72})$/)
  if(!match) return c.json({error:'Device authentication required'},401)
  const db=c.env.DB
  const device=await db.prepare('SELECT e.id FROM endpoints e JOIN device_credentials d ON d.device_id=e.id WHERE d.digest=? AND e.revoked=0').bind(await digest(match[1])).first<string>('id')
  if(!device) return c.json({error:'Invalid device credential'},401)
  c.set('device',device)
  const limit=await db.prepare('INSERT INTO device_limits VALUES(?,?,1) ON CONFLICT(device_id,minute) DO UPDATE SET requests=requests+1 WHERE requests<12 RETURNING requests').bind(device,Math.floor(now()/60)).first()
  if(!limit) return c.json({error:'Device rate limit reached'},429,{'Retry-After':'60'})
  await next()
})
async function getPolicy(db:D1Database,id:string){
  const body=await db.prepare('SELECT p.body FROM endpoints e JOIN collection_policies p ON p.id=e.policy_id WHERE e.id=?').bind(id).first<string>('body')
  if(!body) throw new HTTPError('Endpoint missing',404)
  return policy.parse(JSON.parse(body))
}
app.get('/api/v1/device/policy',async c=>c.json(await getPolicy(c.env.DB,c.get('device'))))
app.post('/api/v1/device/heartbeat',async c=>{
  const body=await parse(c.req.raw,ver)
  const device=c.get('device')
  await c.env.DB.prepare('UPDATE endpoints SET last_seen=?,agent_version=?,public_ip=? WHERE id=? AND revoked=0').bind(now(),body.agentVersion,clientIp(c.req.raw),device).run()
  return c.json({policy:await getPolicy(c.env.DB,device)})
})
app.post('/api/v1/device/telemetry',async c=>{
  const payload=await parse(c.req.raw,batch)
  const device=c.get('device')
  const db=c.env.DB
  const allowed=await getPolicy(db,device)
  const excluded=new Set(allowed.excludedApplications??[])
  const accepted=payload.events.filter(e=>allowed.enabled.includes(e.category) &&
    (e.category!=='processes'||((allowed.applications.includes('*')||e.data.every(p=>allowed.applications.includes(p.name)))&&e.data.every(p=>!excluded.has(p.name)))) &&
    (e.category!=='application_audit'||e.data.every(a=>!excluded.has(a.application))) &&
    (e.category!=='security'||allowed.enabled.includes(topicFor(e.data.signal))))
  const ts=now()
  if(accepted.some(e=>Date.parse(e.at)>Date.now()+300000)) throw new HTTPError('Observation time is in the future')
  const statements=accepted.flatMap(e=>{
    const insert=db.prepare("INSERT INTO telemetry(id,device_id,category,observed,received,body) SELECT ?,?,?,?,?,? FROM endpoints WHERE id=? AND revoked=0 ON CONFLICT(id) DO NOTHING").bind(e.id,device,e.category,e.at,ts,JSON.stringify(e.data),device)
    const match=observe(e)
    if(!match) return [insert]
    const [severity,explanation,remediation]=rules[match.id]
    return [insert,db.prepare('INSERT OR IGNORE INTO alerts(id,device_id,event_id,rule_id,severity,explanation,remediation,evidence,created) SELECT ?,?,?,?,?,?,?,?,? FROM detection_rules JOIN telemetry ON telemetry.id=? AND telemetry.device_id=? AND telemetry.received=? WHERE detection_rules.id=? AND enabled=1 AND ?>=COALESCE(threshold,?)').bind(crypto.randomUUID(),device,e.id,match.id,severity,explanation,remediation,JSON.stringify(match.evidence),ts,e.id,device,ts,match.id,match.value,match.defaultThreshold)]
  })
  if(statements.length) await db.batch([db.prepare('UPDATE endpoints SET last_seen=?,public_ip=? WHERE id=? AND revoked=0').bind(ts,clientIp(c.req.raw),device),...statements])
  return c.json({accepted:accepted.length,filtered:payload.events.length-accepted.length})
})

app.use('*',async(c,next)=>{
  if(!c.req.path.startsWith('/api/v1/admin/')) return c.json({error:'Unknown route'},404)
  if(!['GET','HEAD'].includes(c.req.method) && c.req.header('Origin')!==new URL(c.req.url).origin) return c.json({error:'Same-origin request required'},403)
  if(c.env.APP_ENV==='development' && ['localhost','127.0.0.1','::1','[::1]'].includes(new URL(c.req.url).hostname)) {
    c.set('actor','local-development')
  } else {
    const {ACCESS_TEAM,ACCESS_AUD,ADMIN_EMAILS,ADMIN_CLIENT_IDS}=c.env
    if(!ACCESS_TEAM || !ACCESS_AUD || !(ADMIN_EMAILS||ADMIN_CLIENT_IDS) || !/^[a-z0-9-]+$/.test(ACCESS_TEAM)) return c.text('Access configuration required',503)
    const assertion=c.req.header('Cf-Access-Jwt-Assertion')
    if(!assertion) return c.text('Administrator access required',401)
    const issuer='https://'+ACCESS_TEAM+'.cloudflareaccess.com'
    const keys=jwtKeys.get(issuer) ?? createRemoteJWKSet(new URL(issuer+'/cdn-cgi/access/certs'))
    jwtKeys.set(issuer,keys)
    try {
      const {payload}=await jwtVerify(assertion,keys,{issuer,audience:ACCESS_AUD,algorithms:['RS256'],requiredClaims:['exp']})
      const email=typeof payload.email==='string'?payload.email.toLowerCase():''
      const client=typeof payload.common_name==='string'?payload.common_name:''
      const has=(list:string|undefined,value:string)=>!!value&&!!list?.split(',').some(item=>item.trim().toLowerCase()===value.toLowerCase())
      const actor=has(ADMIN_CLIENT_IDS,client)?'access-service:'+client:
        has(ADMIN_EMAILS,email)&&payload.sub?payload.sub:null
      if(!actor) return c.text('Administrator access required',403)
      c.set('actor',actor)
      if(!['GET','HEAD'].includes(c.req.method)){
        await c.env.DB.prepare('INSERT INTO administrators VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET email=excluded.email,last_seen=excluded.last_seen').bind(actor,email,now()).run()
      }
    } catch { return c.text('Invalid access assertion',401) }
  }
  await next()
})

const admin=new Hono<{Bindings:Env,Variables:{actor:string,device:string}}>()
const audit=(db:D1Database,actor:string,action:string,target:string)=>db.prepare('INSERT INTO audit_logs VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),actor,action,target,now())
const listings={
  endpoints:'SELECT e.*,g.name AS device_group,p.name AS policy_name,(e.revoked=0 AND e.last_seen >= unixepoch()-3*json_extract(p.body,\'$.heartbeat\')) AS online FROM endpoints e JOIN collection_policies p ON e.policy_id=p.id LEFT JOIN device_groups g ON e.group_id=g.id ORDER BY e.last_seen DESC LIMIT 200',
  events:"SELECT t.*,e.name AS endpoint FROM telemetry t JOIN endpoints e ON e.id=t.device_id ORDER BY t.observed DESC LIMIT 200",
  alerts:'SELECT a.*, e.name AS endpoint FROM alerts a JOIN endpoints e ON e.id=a.device_id ORDER BY created DESC LIMIT 200',
  policies:'SELECT * FROM collection_policies ORDER BY name LIMIT 200',
  groups:'SELECT * FROM device_groups ORDER BY name LIMIT 200',
  audit:'SELECT * FROM audit_logs ORDER BY created DESC LIMIT 200',
  rules:'SELECT * FROM detection_rules ORDER BY id',
  settings:'SELECT telemetry_days,audit_days,keyboard_days,audit_events_days FROM retention_settings',
  keyboard:"SELECT t.*,e.name AS endpoint FROM keyboard_activity t JOIN endpoints e ON e.id=t.device_id ORDER BY t.observed DESC LIMIT 200",
  app_audit:"SELECT t.*,e.name AS endpoint FROM application_audit_events t JOIN endpoints e ON e.id=t.device_id ORDER BY t.observed DESC LIMIT 200",
  reports:'SELECT category,COUNT(*) AS observations,COUNT(DISTINCT device_id) AS endpoints FROM telemetry GROUP BY category',
}
for(const [name,sql] of Object.entries(listings)) if(name!=='events') admin.get('/'+name,async c=>c.json((await c.env.DB.prepare(sql).all()).results))
admin.get('/events',async c=>{
  const query=(c.req.query('q')??'').trim().slice(0,100)
  if(!query)return c.json((await c.env.DB.prepare(listings.events).all()).results)
  const result=await c.env.DB.prepare(`
    SELECT t.*,e.name AS endpoint FROM telemetry t JOIN endpoints e ON e.id=t.device_id
    WHERE instr(lower(e.name),lower(?)) OR instr(lower(t.category),lower(?)) OR instr(lower(t.body),lower(?)) OR instr(lower(t.status),lower(?))
    ORDER BY t.observed DESC LIMIT 200
  `).bind(query,query,query,query).all()
  return c.json(result.results)
})
admin.get('/configuration',c=>c.json({environment:c.env.APP_ENV,accessConfigured:Boolean(c.env.ACCESS_TEAM&&c.env.ACCESS_AUD&&(c.env.ADMIN_EMAILS||c.env.ADMIN_CLIENT_IDS)),schemaVersion:version}))
admin.get('/ready',async c=>{
  try{
    const settings=await c.env.DB.prepare('SELECT telemetry_days FROM retention_settings WHERE id=1').first()
    if(settings)return c.json({ready:true,version})
  }catch { /* Return readiness without disclosing internal database details. */ }
  return c.json({error:'D1 migrations required'},503)
})
admin.get('/overview',async c=>{
  const data=await c.env.DB.batch([
    c.env.DB.prepare("SELECT count(*) AS total,coalesce(sum(e.revoked=0 AND e.last_seen>=unixepoch()-3*json_extract(p.body,'$.heartbeat')),0) AS online FROM endpoints e JOIN collection_policies p ON p.id=e.policy_id"),
    c.env.DB.prepare("SELECT count(*) AS active FROM alerts WHERE status='open'"),
    c.env.DB.prepare("SELECT category,count(*) AS total FROM telemetry WHERE received>=unixepoch()-86400 GROUP BY category"),
    c.env.DB.prepare(`SELECT strftime('%Y-%m-%dT%H:%M:%SZ',slot,'unixepoch') AS observed,
      json_object('cpu',round(avg(cpu),1),'memory',round(avg(memory),1)) AS body
      FROM (SELECT CAST(unixepoch(observed)/300 AS INTEGER)*300 AS slot, device_id,
                   avg(json_extract(body,'$.cpu')) AS cpu, avg(json_extract(body,'$.memory')) AS memory
            FROM system_metrics WHERE observed >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-5 hours')
            GROUP BY slot,device_id)
      GROUP BY slot ORDER BY slot DESC LIMIT 60`)
  ])
  return c.json({fleet:data[0].results[0],alerts:data[1].results[0],events:data[2].results,metrics:data[3].results.reverse()})
})
admin.get('/endpoints/:id',async c=>{
  const id=c.req.param('id')
  const device=await c.env.DB.prepare('SELECT e.*, p.name AS policy_name,p.body AS policy_body FROM endpoints e JOIN collection_policies p ON p.id=e.policy_id WHERE e.id=?').bind(id).first()
  if(!device) return c.json({error:'Endpoint missing'},404)
  const data=await c.env.DB.batch(['system','processes','packages','security','keyboard_activity','application_audit'].map(category=>c.env.DB.prepare('SELECT * FROM telemetry WHERE device_id=? AND category=? ORDER BY observed DESC LIMIT ?').bind(id,category,category==='packages'?100:category==='processes'?1:120)))
  return c.json({device,system:data[0].results.reverse(),processes:data[1].results,packages:data[2].results,security:data[3].results,keyboard:data[4].results.reverse(),appAudit:data[5].results.reverse()})
})
admin.post('/enrollment',async c=>{
  const {policyId,name}=await parse(c.req.raw,z.strictObject({policyId:subject,name:subject.optional()}))
  const code=crypto.randomUUID()
  const expires=now()+900
  const db=c.env.DB
  await db.batch([db.prepare('INSERT INTO enrollment_codes(digest,expires,policy_id,device_name) VALUES(?,?,?,?)').bind(await digest(code),expires,policyId,name??null),audit(db,c.get('actor'),'approve_enrollment',policyId)])
  return c.json({code,expires},201)
})
admin.post('/groups',async c=>{
  const {name}=await parse(c.req.raw,z.strictObject({name:subject}))
  const id=crypto.randomUUID(), db=c.env.DB
  await db.batch([db.prepare('INSERT INTO device_groups VALUES(?,?)').bind(id,name),audit(db,c.get('actor'),'create_group',id)])
  return c.json({id},201)
})
admin.post('/policies',async c=>{
  const {name,body}=await parse(c.req.raw,z.strictObject({name:subject,body:policy}))
  const id=crypto.randomUUID(), db=c.env.DB
  await db.batch([db.prepare('INSERT INTO collection_policies VALUES(?,?,?)').bind(id,name,JSON.stringify(body)),audit(db,c.get('actor'),'create_policy',id)])
  return c.json({id},201)
})
admin.patch('/endpoints/:id',async c=>{
  const {policyId,groupId}=await parse(c.req.raw,z.strictObject({policyId:subject,groupId:subject.nullable()}))
  const id=c.req.param('id'), db=c.env.DB
  const [update]=await db.batch([
    db.prepare('UPDATE endpoints SET policy_id=?,group_id=? WHERE id=?').bind(policyId,groupId,id),
    db.prepare("INSERT INTO audit_logs SELECT ?,?,'assign_endpoint',id,? FROM endpoints WHERE id=?").bind(crypto.randomUUID(),c.get('actor'),now(),id)
  ])
  if(!update.meta.changes) throw new HTTPError('Endpoint missing',404)
  return c.json({ok:true})
})
admin.post('/endpoints/:id/:action',async c=>{
  const action=c.req.param('action'), id=c.req.param('id'), db=c.env.DB
  if(!['revoke','remove','rotate'].includes(action)) throw new HTTPError('Unknown endpoint action',404)
  const token=action==='rotate'?key():null
  const change=token ? db.prepare('UPDATE device_credentials SET digest=? WHERE device_id=? AND EXISTS(SELECT 1 FROM endpoints WHERE id=? AND revoked=0)').bind(await digest(token),id,id)
    : action==='remove'?db.prepare('DELETE FROM endpoints WHERE id=?').bind(id)
    : db.prepare('UPDATE endpoints SET revoked=1 WHERE id=?').bind(id)
  const [result]=await db.batch([change,db.prepare('INSERT INTO audit_logs SELECT ?,?,?,?,? WHERE changes()>0').bind(crypto.randomUUID(),c.get('actor'),action,id,now())])
  if(!result.meta.changes) throw new HTTPError('Active endpoint or credential missing',404)
  return c.json(token?{token}:{ok:true})
})
for(const [path,table,values] of [
  ['alerts','alerts',['open','acknowledged','resolved']],
  ['events','telemetry',['new','investigating','closed']],
] as const) admin.patch('/'+path+'/:id',async c=>{
  const {status}=await parse(c.req.raw,z.strictObject({status:z.enum(values)}))
  const id=c.req.param('id'), db=c.env.DB
  const [result]=await db.batch([db.prepare('UPDATE '+table+' SET status=? WHERE id=?'+(table==='telemetry'?" AND category='security'":'')).bind(status,id),db.prepare('INSERT INTO audit_logs SELECT ?,?,?,?,? WHERE changes()>0').bind(crypto.randomUUID(),c.get('actor'),'update_'+path,id,now())])
  if(!result.meta.changes) throw new HTTPError('Record missing',404)
  return c.json({ok:true})
})
admin.patch('/rules/:id',async c=>{
  const {enabled,threshold}=await parse(c.req.raw,z.strictObject({enabled:z.boolean(),threshold:z.number().int().min(1).max(100000).nullable().optional()}))
  const id=c.req.param('id'), db=c.env.DB
  if(!Object.hasOwn(rules,id)) throw new HTTPError('Rule missing',404)
  const configurable=['authentication_failures','security_updates','resource_pressure'].includes(id)
  if(threshold!==undefined&&(!configurable||(id==='resource_pressure'&&threshold!==null&&threshold>100))) throw new HTTPError('Unsupported rule threshold')
  const update=threshold===undefined?db.prepare('UPDATE detection_rules SET enabled=? WHERE id=?').bind(Number(enabled),id):
    db.prepare('UPDATE detection_rules SET enabled=?,threshold=? WHERE id=?').bind(Number(enabled),threshold,id)
  await db.batch([update,audit(db,c.get('actor'),'update_rule',id)])
  return c.json({ok:true})
})
admin.patch('/settings',async c=>{
  const days=z.number().int().min(1).max(365)
  const {telemetryDays,auditDays,keyboardDays,auditEventsDays}=await parse(c.req.raw,z.strictObject({telemetryDays:days,auditDays:days,keyboardDays:days.optional(),auditEventsDays:days.optional()}))
  const db=c.env.DB
  await db.batch([db.prepare('UPDATE retention_settings SET telemetry_days=?,audit_days=?,keyboard_days=COALESCE(?,keyboard_days),audit_events_days=COALESCE(?,audit_events_days) WHERE id=1').bind(telemetryDays,auditDays,keyboardDays??null,auditEventsDays??null),audit(db,c.get('actor'),'update_retention','1')])
  return c.json({ok:true})
})
app.route('/api/v1/admin',admin)

export default {
  fetch: app.fetch,
  async scheduled(_event:ScheduledController,env:Env){
    const ts=now()
    const [severity,explanation,remediation]=rules.health_failure
    await env.DB.prepare(`
      INSERT OR IGNORE INTO alerts(id,device_id,rule_id,severity,explanation,remediation,evidence,created)
      SELECT e.id||':offline:'||e.last_seen,e.id,'health_failure',?,?,?,
             json_object('lastHeartbeat',e.last_seen),?
      FROM endpoints e
      JOIN collection_policies p ON p.id=e.policy_id
      JOIN detection_rules r ON r.id='health_failure' AND r.enabled=1
      WHERE e.revoked=0 AND e.last_seen<?-3*json_extract(p.body,'$.heartbeat')
    `).bind(severity,explanation,remediation,ts,ts).run()
    for(const [table,predicate] of [
      ['telemetry',"category NOT IN ('keyboard_activity','application_audit') AND received<?-86400*(SELECT telemetry_days FROM retention_settings WHERE id=1)"],
      ['telemetry',"category='keyboard_activity' AND received<?-86400*(SELECT keyboard_days FROM retention_settings WHERE id=1)"],
      ['telemetry',"category='application_audit' AND received<?-86400*(SELECT audit_events_days FROM retention_settings WHERE id=1)"],
      ['alerts','created<?-86400*(SELECT telemetry_days FROM retention_settings WHERE id=1)'],
      ['audit_logs','created<?-86400*(SELECT audit_days FROM retention_settings WHERE id=1)'],
      ['enrollment_codes','expires<?'],
      ['device_limits','minute<CAST(?/60 AS INTEGER)-5']
    ]) await env.DB.prepare('DELETE FROM '+table+' WHERE rowid IN (SELECT rowid FROM '+table+' WHERE '+predicate+' LIMIT 5000)').bind(ts).run()
  }
}
