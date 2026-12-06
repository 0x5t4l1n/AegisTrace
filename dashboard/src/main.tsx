import {lazy,Suspense,useEffect,useRef,useState,type FormEvent,type ReactNode} from 'react'
import {createRoot} from 'react-dom/client'
import {Activity,ShieldCheck} from 'lucide-react'
import {defaultPolicy} from '../../shared/contracts.ts'
import './style.css'

const Chart=lazy(()=>import('./Chart.tsx'))

type Session = {signedIn:boolean,configured:boolean,url?:string}
type Row = Record<string,string|number|null>
type Detail = {device:Row,system:Row[],processes:Row[],packages:Row[],security:Row[]}
type Overview = {fleet:{total:number,online:number},alerts:{active:number},events:Row[],metrics:Row[]}
const pages={setup:'Setup',overview:'Overview',endpoints:'Endpoints',events:'Live Events',alerts:'Security Alerts',rules:'Detection Rules',policies:'Policies',groups:'Device Groups',reports:'Reports',audit:'Audit Logs',settings:'Administration Settings',configuration:'Cloudflare Configuration',demo:'Demo',lab:'Input Lab'}
const time=(v:unknown)=>new Date(typeof v==='number'?v*1000:String(v)).toLocaleString()
const decode=(v:unknown)=>JSON.parse(String(v))
async function local<T>(path:string,method='GET',data?:unknown):Promise<T>{
  const response=await fetch(path,{method,headers:{'Content-Type':'application/json','X-AegisTrace-Local':'1'},body:method==='GET'?undefined:JSON.stringify(data??{})})
  if(!response.ok) {
    const body=await response.json<{error?:string}>().catch(()=>null)
    throw new Error(body?.error??'Request failed ('+response.status+')')
  }
  return response.json()
}
const api=<T,>(path:string,method='GET',data?:unknown)=>local<T>('/api/v1/admin/'+path,method,data)

function Table({rows,columns}:{rows:Row[],columns?:Record<string,string>}) {
  if(!rows.length) return <p className="muted">No records yet.</p>
  const fields=Object.entries(columns??Object.fromEntries(Object.keys(rows[0]).map(key=>[key,key.replaceAll('_',' ')])))
  return <div className="scroll"><table><thead><tr>{fields.map(([key,label])=><th key={key}>{label}</th>)}</tr></thead>
    <tbody>{rows.map((row,index)=><tr key={String(row.id??index)}>{fields.map(([key])=>{
      const value=row[key]
      return <td key={key}>{key==='name'&&'agent_version' in row?<a href={'#endpoints/'+row.id}>{value}</a>:
        ['last_seen','created','observed'].includes(key)?time(value):key==='online'?(value?'Online':row.revoked?'Revoked':'Offline'):value??'Unavailable'}</td>
    })}</tr>)}</tbody></table></div>
}
function Lab(){
  const [stats,setStats]=useState({count:0,first:0,last:0,gaps:0,frequencies:{} as Record<string,number>})
  const [active,setActive]=useState(false)
  const [latency,setLatency]=useState<number>()
  const [trial,setTrial]=useState(false)
  const cue=useRef<number|undefined>(undefined)
  const pad=useRef<HTMLDivElement>(null)
  function observe(code:string, physical=false){
    const stamp=performance.now()
    if(physical&&cue.current!==undefined){
      setLatency(Math.round(stamp-cue.current));cue.current=undefined;setTrial(false)
    }
    setStats(s=>({count:s.count+1,first:s.first||stamp,last:stamp,gaps:s.gaps+(s.count?stamp-s.last:0),frequencies:{...s.frequencies,[code]:(s.frequencies[code]??0)+1}}))
  }
  const codes=['QWERTYUIOP','ASDFGHJKL','ZXCVBNM'].map(row=>[...row].map(key=>'Key'+key))
  return <section><h2>Keyboard diagnostics</h2><p>Focus the test pad to count physical key positions. Results stay in this page.</p>
    <div ref={pad} className="pad" tabIndex={0} aria-label="Keyboard test pad" onFocus={()=>setActive(true)} onBlur={()=>setActive(false)} onKeyDown={e=>{
      if(e.key==='Escape'){e.currentTarget.blur();return}
      if(e.key==='Tab'||e.repeat||e.ctrlKey||e.metaKey||e.altKey||e.nativeEvent.isComposing)return
      e.preventDefault()
      observe(e.code||'Unknown',true)
    }}>{trial?'Press any key now':active?'Test pad active':'Focus the test pad'}</div>
    <div aria-hidden="true">{[...codes,['ShiftLeft','Space','Enter','Backspace']].map((row,i)=><div className="keys" key={i}>{row.map(key=><span className={stats.frequencies[key]?'tested':''} key={key}>{key.replace(/^Key/,'')}</span>)}</div>)}</div>
    <p>{stats.count} presses · {stats.count>1?Math.round(60000*(stats.count-1)/Math.max(1,stats.last-stats.first)):0} keys/min · {stats.count>1?Math.round(stats.gaps/(stats.count-1)):0} ms mean inter-key interval</p>
    <button onClick={()=>{setTrial(true);setLatency(undefined);pad.current?.focus();cue.current=performance.now()}}>Start response test</button>{' '}
    <button onClick={()=>observe('KeyA')}>Simulate A</button>{' '}
    <button onClick={()=>{setStats({count:0,first:0,last:0,gaps:0,frequencies:{}});setLatency(undefined);setTrial(false);cue.current=undefined}}>Reset results</button>
    {latency!==undefined&&<p role="status">Response latency: {latency} ms</p>}
    <Table rows={Object.entries(stats.frequencies).map(([key,count])=>({key,count}))}/>
  </section>
}
const fields=(form:FormEvent<HTMLFormElement>)=>{form.preventDefault();return new FormData(form.currentTarget)}
function App(){
  const [session,setSession]=useState<Session>()
  const [search,setSearch]=useState('')
  const [route,setRoute]=useState(location.hash.slice(1)||'overview')
  const [theme,setTheme]=useState(localStorage.getItem('aegis-theme')??'system')
  const [result,setResult]=useState<{path:string,data:unknown}>()
  const [related,setRelated]=useState<{groups:Row[],policies:Row[]}>({groups:[],policies:[]})
  const [error,setError]=useState('')
  const [notice,setNotice]=useState('')
  const [generation,refresh]=useState(0)
  const [busy,setBusy]=useState(false)
  useEffect(()=>{const change=()=>{setRoute(location.hash.slice(1)||'overview');setNotice('');setError('')};window.addEventListener('hashchange',change);return ()=>window.removeEventListener('hashchange',change)},[])
  useEffect(()=>{document.documentElement.dataset.theme=theme;localStorage.setItem('aegis-theme',theme)},[theme])
  useEffect(()=>{void local<Session>('/local/session').then(setSession).catch(e=>setError(e.message))},[])
  const [requested,id]=route.split('/')
  const page=session?.configured?requested:'setup'
  const title=page==='endpoints'&&id?'Device details':Object.hasOwn(pages,page)?pages[page as keyof typeof pages]:undefined
  useEffect(()=>{
    if(!session?.configured||!title||page==='lab'||page==='setup'||page==='demo')return
    let live=true
    async function load(){
      try{
        const data=await api(route+(page==='events'&&search?'?q='+encodeURIComponent(search):''))
        const lists=page==='endpoints'?await Promise.all([api<Row[]>('groups'),api<Row[]>('policies')]):null
        if(live){setResult({path:route,data});if(lists)setRelated({groups:lists[0],policies:lists[1]});setError('')}
      }catch(e){if(live)setError((e as Error).message)}
    }
    void load()
    const timer=setInterval(load,15000)
    return ()=>{live=false;clearInterval(timer)}
  },[route,page,title,generation,session?.configured,search])
  async function mutate(path:string,method:string,data?:unknown){
    setBusy(true);setNotice('');setError('')
    try{
      const answer=await api<{code?:string,token?:string}>(path,method,data)
      setNotice(answer.code?'Enrollment code (expires in 15 minutes): '+answer.code:answer.token?'New device credential: '+answer.token:'Change saved.')
      refresh(n=>n+1)
      if(path.endsWith('/remove'))location.hash='endpoints'
    }catch(e){setError((e as Error).message)}finally{setBusy(false)}
  }
  const data=result?.path===route?result.data:undefined
  const options=(rows:Row[])=>rows.map(row=><option key={row.id} value={String(row.id)}>{row.name}</option>)
  function content():ReactNode{
    if(page==='setup')return <section><h2>Connect AegisTrace Admin</h2>
      {!session?<p>Checking local session…</p>:!session.signedIn?
        <form onSubmit={e=>{const f=fields(e);setError('');void local<Session>('/local/session','POST',{code:f.get('code')}).then(setSession).catch(e=>setError(e.message))}}>
          <label>Local unlock code <input name="code" type="password" required autoComplete="off"/></label><button>Unlock Admin</button>
        </form>:<>
        <ol className="setup-list"><li>Create your own D1 database and apply the Worker migrations.</li><li>Deploy the Worker and create an Access Service Auth policy for this Admin instance.</li><li>Test and save the connection, then set retention and enroll an endpoint below.</li></ol>
        <form onSubmit={e=>{
          const f=fields(e);setBusy(true);setError('')
          void local<{configured:boolean,url:string}>('/local/connection','POST',{url:f.get('url'),clientId:f.get('clientId'),clientSecret:f.get('clientSecret')})
            .then(value=>{setRoute('setup');setSession({signedIn:true,...value});setNotice('Worker, Access and D1 checks passed.')})
            .catch(e=>setError(e.message)).finally(()=>setBusy(false))
        }}><label>Worker URL <input type="url" name="url" required defaultValue={session.url}/></label>
          <label>Access client ID <input name="clientId" autoComplete="off"/></label>
          <label>Access client secret <input type="password" name="clientSecret" autoComplete="off"/></label>
          <button disabled={busy}>Test and save connection</button></form>
        {session.configured&&<><h3>Enroll the first endpoint</h3><form onSubmit={e=>{
          const f=fields(e)
          void (async()=>{
            setBusy(true);setError('');setNotice('')
            try{
              await api('settings','PATCH',{telemetryDays:Number(f.get('telemetry')),auditDays:Number(f.get('audit'))})
              const enabled=f.getAll('enabled')
              const policy=await api<{id:string}>('policies','POST',{name:'Setup '+crypto.randomUUID().slice(0,8),body:{...defaultPolicy,enabled,applications:String(f.get('applications')).split(',').map(s=>s.trim()).filter(Boolean)}})
              const {code}=await api<{code:string}>('enrollment','POST',{policyId:policy.id,name:f.get('name')})
              setNotice('Enrollment code (expires in 15 minutes): '+code)
            }catch(e){setError((e as Error).message)}finally{setBusy(false)}
          })()
        }}>
          <label>Device name <input name="name" required maxLength={100}/></label>
          <label>Telemetry retention (days) <input name="telemetry" type="number" min={1} max={365} defaultValue={30} required/></label>
          <label>Audit retention (days) <input name="audit" type="number" min={1} max={365} defaultValue={90} required/></label>
          <fieldset><legend>Approved categories</legend>{['system','processes','packages','security'].map(category=><label key={category} className="check"><input type="checkbox" name="enabled" value={category} defaultChecked={category==='system'}/>{category}</label>)}</fieldset>
          <label>Approved process names, comma separated <input name="applications"/></label><button disabled={busy}>Save settings and create enrollment code</button>
        </form><p>On the endpoint, run <code>aegistrace enroll --url {session.url}</code> as the service account, enter the code, and enable the locally approved categories before starting the service.</p></>}
      </>}
    </section>
    if(page==='demo')return <section><h2>Synthetic demonstration</h2><p>These examples are generated locally and never sent to a Worker.</p>
      <Table rows={[{endpoint:'Example workstation',status:'Online',cpu:'28%',memory:'44%'},{endpoint:'Example laptop',status:'Offline',cpu:'Unavailable',memory:'Unavailable'}]}/>
    </section>
    if(page==='lab')return <Lab/>
    if(!title)return <p>Page unavailable.</p>
    if(data===undefined)return <p>{error?'Data unavailable.':'Loading…'}</p>
    const rows=data as Row[]
    if(page==='overview'){
      const view=data as Overview
      return <><div className="stats">{[['Enrolled',view.fleet.total],['Online',view.fleet.online],['Offline',view.fleet.total-view.fleet.online],['Open alerts',view.alerts.active]].map(([label,value])=><div key={label}><strong>{value}</strong><span>{label}</span></div>)}</div>
        <Suspense fallback={<section>Loading chart…</section>}><Chart rows={view.metrics} title="Fleet CPU and memory averages (5-minute intervals)"/></Suspense><section><h2>Telemetry received in the last 24 hours</h2><Table rows={view.events}/></section></>
    }
    if(page==='endpoints'&&id){
      const detail=data as Detail, latest=detail.system.at(-1)
      const system=latest?decode(latest.body):null
      const previous=detail.system.at(-2)
      const counters=previous?decode(previous.body):null
      const seconds=latest&&previous?(Date.parse(String(latest.observed))-Date.parse(String(previous.observed)))/1000:0
      const rate=(name:string)=>seconds>0&&counters&&system.uptime>=counters.uptime&&system[name]>=counters[name]
        ? Math.round((system[name]-counters[name])/seconds):null
      const packageSnapshot=detail.packages.filter(row=>row.observed===detail.packages[0]?.observed)
      return <><section><h2>{detail.device.name}</h2>
        <p>{detail.device.os} · Agent {detail.device.agent_version} · Last heartbeat {time(detail.device.last_seen)}</p>
        <details><summary>Approved policy · {detail.device.policy_name}</summary>
          <pre className="evidence">{JSON.stringify(decode(detail.device.policy_body),null,2)}</pre></details>
        <form key={id} onSubmit={e=>{const f=fields(e);void mutate(route,'PATCH',{policyId:f.get('policy'),groupId:f.get('group')||null})}}>
          <label>Policy <select name="policy" defaultValue={String(detail.device.policy_id)}>{options(related.policies)}</select></label>
          <label>Group <select name="group" defaultValue={String(detail.device.group_id??'')}><option value="">Ungrouped</option>{options(related.groups)}</select></label>
          <button disabled={busy}>Save assignment</button>
        </form>
        <div className="actions">{['rotate','revoke','remove'].map(action=><button type="button" key={action} disabled={busy||(action==='rotate'&&!!detail.device.revoked)} onClick={()=>{if(confirm(action+' endpoint '+detail.device.name+'?'))void mutate(route+'/'+action,'POST')}}>{action} endpoint</button>)}</div>
      </section><Suspense fallback={<section>Loading chart…</section>}><Chart rows={detail.system}/></Suspense>
        {system&&<section><h2>System health</h2><Table rows={[{kernel:system.kernel,cpu:system.cpuModel,temperature:system.temperature,swap:system.swap,uptime:system.uptime,firewall:system.firewall}]}/>
          <h3>Disks</h3><Table rows={system.disks}/><h3>Battery</h3><Table rows={system.battery?[{...system.battery,charging:system.battery.charging?'Yes':'No'}]:[]}/>
          <h3>Network and disk counters (bytes)</h3><Table rows={[{uploaded:system.sentBytes,downloaded:system.receivedBytes,read:system.readBytes,written:system.writeBytes}]}/>
          <h3>Network throughput (bytes/sec)</h3><Table rows={[{upload:rate("sentBytes"),download:rate("receivedBytes")}]}/>
          <h3>System services</h3><Table rows={system.services}/></section>}
        <section><h2>Approved processes</h2><Table rows={detail.processes.length?decode(detail.processes[0].body):[]}/></section>
        <section><h2>Package inventory</h2>{!!packageSnapshot.length&&<p>{packageSnapshot.length} of {decode(packageSnapshot[0].body).parts} inventory parts · Available updates: {decode(packageSnapshot[0].body).availableUpdates??'Unavailable'} · Security updates: {decode(packageSnapshot[0].body).securityUpdates??'Unavailable'}</p>}<Table rows={packageSnapshot.flatMap(row=>decode(row.body).items)}/></section>
        <section><h2>Security events</h2><Table rows={detail.security} columns={{observed:'Observed',body:'Evidence',status:'Investigation'}}/></section></>
    }
    if(page==='endpoints') {
      const term=search.trim().toLowerCase()
      const filtered=term?rows.filter(row=>[row.name,row.os,row.device_group,row.policy_name].some(v=>String(v??'').toLowerCase().includes(term))):rows
      return <section><form onSubmit={e=>{const f=fields(e);void mutate('enrollment','POST',{policyId:f.get('policy')})}}>
        <label>Enrollment policy <select name="policy">{options(related.policies)}</select></label><button disabled={busy||!related.policies.length}>Create one-time code</button></form>
        <label>Filter endpoints <input type="search" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Name, OS, group, or policy"/></label>
        <Table rows={filtered} columns={{name:'Device',os:'OS',agent_version:'Agent',online:'Status',last_seen:'Last heartbeat',device_group:'Group',policy_name:'Policy'}}/></section>
    }
    if(page==='groups'||page==='policies')return <section><form onSubmit={e=>{
      const f=fields(e)
      try{void mutate(page,'POST',{name:f.get('name'),...(page==='policies'?{body:decode(f.get('policy'))}:{})})}
      catch{setError('Enter a valid JSON collection policy.')}
    }}><label>Name <input name="name" required maxLength={100}/></label>
      {page==='policies'&&<label>Collection policy JSON <textarea name="policy" defaultValue={JSON.stringify(defaultPolicy,null,2)} rows={9}/></label>}
      <button disabled={busy}>Create {page==='groups'?'group':'policy'}</button></form><Table rows={rows}/></section>
    if(page==='settings')return <section><form key={`${rows[0]?.telemetry_days}-${rows[0]?.audit_days}`} onSubmit={e=>{const f=fields(e);void mutate(page,'PATCH',{telemetryDays:Number(f.get('telemetry')),auditDays:Number(f.get('audit'))})}}>
      <label>Telemetry retention (days) <input required name="telemetry" type="number" min={1} max={365} defaultValue={rows[0]?.telemetry_days??30}/></label>
      <label>Audit retention (days) <input required name="audit" type="number" min={1} max={365} defaultValue={rows[0]?.audit_days??90}/></label>
      <button disabled={busy}>Save retention</button></form></section>
    if(page==='configuration'){
      const config=data as {environment:string,accessConfigured:boolean,schemaVersion:number}
      return <section><Table rows={[{environment:config.environment,access:config.accessConfigured?'Configured':'Missing',contract:config.schemaVersion}]}/></section>
    }
    if(['events','alerts','rules'].includes(page)){
      const term=search.trim().toLowerCase()
      const visible=page==='alerts'&&term?rows.filter(row=>[row.explanation,row.endpoint,row.severity,row.status].some(v=>String(v??'').toLowerCase().includes(term))):rows
      return <section>{(page==='events'||page==='alerts')&&<label>{page==='events'?'Search events':'Filter alerts'} <input type='search' value={search} onChange={e=>setSearch(e.target.value)} placeholder={page==='alerts'?'Severity, status, endpoint, or rule':'Search events'}/></label>}{!visible.length?<p className="muted">No records yet.</p>:<ul className="feed">{visible.map(row=><li key={row.id}>
      <div><strong>{row.explanation??(row.body?decode(row.body).signal:row.id)}</strong>{row.endpoint&&<p>{row.endpoint} · {time(row.observed??row.created)}{row.severity?' · '+row.severity:''}</p>}
      {row.remediation&&<p>{row.remediation}</p>}{(row.evidence||row.body)&&<p className="evidence">{row.evidence??row.body}</p>}</div>
      {page==='rules'?<div>
        <button disabled={busy} onClick={()=>void mutate(page+'/'+row.id,'PATCH',{enabled:!row.enabled})}>{row.enabled?'Disable':'Enable'}</button>
        {['authentication_failures','security_updates','resource_pressure'].includes(String(row.id))&&
          <form onSubmit={e=>{const f=fields(e);void mutate(page+'/'+row.id,'PATCH',{enabled:!!row.enabled,threshold:f.get('threshold')?Number(f.get('threshold')):null})}}>
          <label>Threshold <input name="threshold" type="number" min={1} max={row.id==='resource_pressure'?100:100000} defaultValue={row.threshold??''} placeholder="Default"/></label><button disabled={busy}>Save threshold</button></form>}
      </div>:
        <label>Status <select disabled={busy} value={String(row.status)} onChange={e=>void mutate(page+'/'+row.id,'PATCH',{status:e.target.value})}>
          {(page==='alerts'?['open','acknowledged','resolved']:['new','investigating','closed']).map(status=><option key={status}>{status}</option>)}</select></label>}
    </li>)}</ul>}</section>
    }
    if(page==='reports'){
      const download=(content:string,type:string,filename:string)=>{
        const url=URL.createObjectURL(new Blob([content],{type}))
        const link=document.createElement('a');link.href=url;link.download=filename;link.click()
        setTimeout(()=>URL.revokeObjectURL(url),1000)
      }
      return <section><div className="actions"><button disabled={!rows.length} onClick={()=>{
        const csv=['category,observations,endpoints',...rows.map(row=>[row.category,row.observations,row.endpoints].join(','))].join(String.fromCharCode(10))
        download(csv,'text/csv','aegistrace-report.csv')
      }}>Export aggregate CSV</button><button disabled={!rows.length} onClick={()=>{
        download(JSON.stringify(rows,null,2),'application/json','aegistrace-report.json')
      }}>Export aggregate JSON</button></div><Table rows={rows}/></section>
    }
    return <section><Table rows={rows}/></section>
  }
  return <div className="shell"><aside>
    <a className="brand" href="#overview"><ShieldCheck size={24}/> AegisTrace</a>
    <nav aria-label="Administration">{Object.entries(pages).filter(([key])=>session?.configured||key==='setup').map(([key,label])=><a key={key} href={'#'+key} aria-current={page===key?'page':undefined}>{label}</a>)}</nav>
    <label className="theme">Theme <select value={theme} onChange={e=>setTheme(e.target.value)}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>
  </aside><main><header><Activity size={19} aria-hidden="true"/><h1>{title??'Page unavailable'}</h1></header>
    {error&&<p role="alert" className="message">{error}</p>}{notice&&<p role="status" className="message">{notice}</p>}{content()}
  </main></div>
}
createRoot(document.getElementById('root')!).render(<App/>)
