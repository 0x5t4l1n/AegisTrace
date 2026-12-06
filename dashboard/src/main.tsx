import {lazy,Suspense,useEffect,useRef,useState,type FormEvent,type ReactNode} from 'react'
import {createRoot} from 'react-dom/client'
import {
  Activity,AlertTriangle,BarChart3,CheckCircle2,Cloud,Cpu,Download,FileText,
  FolderTree,Keyboard,Laptop,LayoutDashboard,Lock,RefreshCw,Settings,ShieldAlert,
  ShieldCheck,Sliders,Terminal,Users,
} from 'lucide-react'
import {defaultPolicy} from '../../shared/contracts.ts'
import './style.css'

const Chart=lazy(()=>import('./Chart.tsx'))

type Session = {signedIn:boolean,configured:boolean,url?:string}
type Row = Record<string,string|number|null>
type Detail = {device:Row,system:Row[],processes:Row[],packages:Row[],security:Row[],keyboard?:Row[],appAudit?:Row[]}
type Overview = {fleet:{total:number,online:number},alerts:{active:number},events:Row[],metrics:Row[]}

const pages={
  setup:'Setup',overview:'Overview',endpoints:'Endpoints',keyboard:'Keyboard Activity',
  app_audit:'Application Audit',
  events:'Live Events',alerts:'Security Alerts',rules:'Detection Rules',policies:'Policies',
  groups:'Device Groups',reports:'Reports',audit:'Audit Logs',settings:'Administration Settings',
  configuration:'Cloudflare Configuration',demo:'Demo',lab:'Input Lab'
}
const navIcons: Record<keyof typeof pages, ReactNode> = {
  setup:<Settings size={16}/>,
  overview:<LayoutDashboard size={16}/>,
  endpoints:<Laptop size={16}/>,
  keyboard:<Keyboard size={16}/>,
  app_audit:<FileText size={16}/>,
  events:<Activity size={16}/>,
  alerts:<ShieldAlert size={16}/>,
  rules:<Sliders size={16}/>,
  policies:<FileText size={16}/>,
  groups:<FolderTree size={16}/>,
  reports:<BarChart3 size={16}/>,
  audit:<Users size={16}/>,
  settings:<Lock size={16}/>,
  configuration:<Cloud size={16}/>,
  demo:<Cpu size={16}/>,
  lab:<Terminal size={16}/>,
}
const navGroups=[
  {label:'Monitor',keys:['overview','endpoints','keyboard','app_audit','events','alerts'] as const},
  {label:'Configure',keys:['setup','policies','rules','groups','reports','audit','settings','configuration'] as const},
  {label:'Tools',keys:['demo','lab'] as const},
]

const time=(v:unknown)=>new Date(typeof v==='number'?v*1000:String(v)).toLocaleString()
const decode=(v:unknown)=>JSON.parse(String(v))
const span=(sec:number)=>sec>=3600?Math.round(sec/3600)+' hr':sec>=60?Math.round(sec/60)+' min':sec+' sec'
function describePolicy(raw:unknown){
  try{
    const p=typeof raw==='string'?JSON.parse(raw):raw as Record<string,unknown>
    const enabled=Array.isArray(p.enabled)?p.enabled as string[]:[]
    const apps=Array.isArray(p.applications)?p.applications as string[]:[]
    const excluded=Array.isArray(p.excludedApplications)?p.excludedApplications as string[]:[]
    const sched=p.schedule as {startHour:number,endHour:number}|undefined
    const parts:string[]=[]
    if(enabled.includes('system'))parts.push(`System health every ${span(Number(p.system??60))}`)
    if(enabled.includes('processes'))parts.push(`Processes (${apps.includes('*')?'all running apps':apps.length?apps.join(', '):'none listed'}) every ${span(Number(p.processes??300))}`)
    if(enabled.includes('packages'))parts.push(`Packages every ${span(Number(p.packages??3600))}`)
    if(enabled.includes('security'))parts.push('Security signals')
    if(enabled.includes('keyboard_activity'))parts.push(`Aggregate keyboard & mouse activity every ${span(Number(p.keyboard??60))}`)
    if(enabled.includes('application_audit'))parts.push(`Sanitized application audit every ${span(Number(p.applicationAudit??60))}`)
    const hours=sched?`Active ${String(sched.startHour).padStart(2,'0')}:00–${String(sched.endHour).padStart(2,'0')}:00`:'Active 24/7'
    const excl=excluded.length?` · Excludes: ${excluded.join(', ')}`:''
    return `${parts.length?parts.join(' · '):'Heartbeat only'} · Checks in every ${span(Number(p.heartbeat??60))} · ${hours}${excl}`
  }catch{return 'Custom policy'}
}
const formatBytes=(v:unknown)=>{
  const n=Number(v)
  if(!Number.isFinite(n)||n<0)return 'Unavailable'
  if(n<1024)return n+' B'
  if(n<1048576)return (n/1024).toFixed(1)+' KB'
  if(n<1073741824)return (n/1048576).toFixed(1)+' MB'
  return (n/1073741824).toFixed(2)+' GB'
}

async function local<T>(path:string,method='GET',data?:unknown):Promise<T>{
  const response=await fetch(path,{method,headers:{'Content-Type':'application/json','X-KernVigil-Local':'1'},body:method==='GET'?undefined:JSON.stringify(data??{})})
  if(!response.ok) {
    const body=await response.json<{error?:string}>().catch(()=>null)
    throw new Error(body?.error??'Request failed ('+response.status+')')
  }
  return response.json()
}
const api=<T,>(path:string,method='GET',data?:unknown)=>local<T>('/api/v1/admin/'+path,method,data)

function Pager({total,pageNum,size,onPage}:{total:number,pageNum:number,size:number,onPage:(n:number)=>void}){
  const pages=Math.max(1,Math.ceil(total/size))
  if(total<=size)return null
  const start=(pageNum-1)*size+1, end=Math.min(total,pageNum*size)
  return <div className="pager">
    <span>Showing {start}–{end} of {total}</span>
    <div className="actions" style={{marginBottom:0}}>
      <button type="button" disabled={pageNum<=1} onClick={()=>onPage(pageNum-1)}>Previous</button>
      <span>Page {pageNum} / {pages}</span>
      <button type="button" disabled={pageNum>=pages} onClick={()=>onPage(pageNum+1)}>Next</button>
    </div>
  </div>
}

function Table({rows,columns,emptyText='No records yet.'}:{rows:Row[],columns?:Record<string,string>,emptyText?:string}) {
  if(!rows.length) return <div className="empty-state"><p>{emptyText}</p></div>
  const fields=Object.entries(columns??Object.fromEntries(Object.keys(rows[0]).map(key=>[key,key.replaceAll('_',' ')])))
  return <div className="scroll"><table><thead><tr>{fields.map(([key,label])=><th key={key}>{label}</th>)}</tr></thead>
    <tbody>{rows.map((row,index)=><tr key={String(row.id??index)}>{fields.map(([key])=>{
      const value=row[key]
      return <td key={key}>{key==='name'&&'agent_version' in row?<a href={'#endpoints/'+row.id}>{value}</a>:
        ['last_seen','created','observed'].includes(key)?time(value):
        key==='online'?<span className={'badge '+(value?'ok':row.revoked?'danger':'warn')}>{value?'Online':row.revoked?'Revoked':'Offline'}</span>:
        key==='severity'?<span className={'badge '+(value==='high'?'danger':value==='medium'?'warn':'ok')}>{value}</span>:
        value??'Unavailable'}</td>
    })}</tr>)}</tbody></table></div>
}

const RELEASE_BASE='https://github.com/0x5t4l1n/KernVigil/releases/download/v1.0.0-rc.2'
function buildInstallScript(url:string,code?:string,categories:string[]=['system']){
  const cats=categories.length?categories.join(' '):'system'
  return ['#!/bin/sh','set -eu',`WORKER_URL='${url}'`,`CODE='${code??''}'`,
    'echo "Installing KernVigil endpoint agent..."',
    'if command -v apt-get >/dev/null 2>&1; then',
    `  curl -fsSLO '${RELEASE_BASE}/kernvigil_1.0.0.rc2_all.deb'`,
    '  sudo apt-get install -y ./kernvigil_1.0.0.rc2_all.deb',
    '  if [ -n "$CODE" ]; then printf "%s\\n" "$CODE" | sudo -u kernvigil kernvigil enroll --url "$WORKER_URL"; else sudo -u kernvigil kernvigil enroll --url "$WORKER_URL"; fi',
    `  sudo -u kernvigil kernvigil configure --enable ${cats}`,
    '  sudo systemctl enable --now kernvigil.service',
    'else',
    `  python3 -m pip install --user '${RELEASE_BASE}/kernvigil-1.0.0rc2-py3-none-any.whl'`,
    '  BIN="$(command -v kernvigil || echo "$HOME/.local/bin/kernvigil")"',
    '  STATE="$HOME/.local/share/kernvigil"',
    '  if [ -n "$CODE" ]; then printf "%s\\n" "$CODE" | "$BIN" --state "$STATE" enroll --url "$WORKER_URL"; else "$BIN" --state "$STATE" enroll --url "$WORKER_URL"; fi',
    `  "$BIN" --state "$STATE" configure --enable ${cats}`,
    '  echo "Starting KernVigil agent in background..."',
    '  nohup "$BIN" --state "$STATE" run > "$STATE/agent.log" 2>&1 &',
    '  echo "KernVigil is now monitoring. Logs: $STATE/agent.log"',
    'fi'].join('\n')
}
function triggerDownload(content:string,type:string,filename:string){
  const blobUrl=URL.createObjectURL(new Blob([content],{type}))
  const link=document.createElement('a');link.href=blobUrl;link.download=filename;link.click()
  setTimeout(()=>URL.revokeObjectURL(blobUrl),1000)
}

function InstallerCard({url,code,stepLabel}:{url?:string,code?:string,stepLabel?:string}){
  const [distro,setDistro]=useState<'auto'|'deb'|'pip'>('auto')
  const [copied,setCopied]=useState(false)
  if(!url)return null
  const enrollArg=code?`printf '%s\\n' '${code}' | `:''
  const oneStep=distro==='deb'
    ?`curl -fsSLO '${RELEASE_BASE}/kernvigil_1.0.0.rc2_all.deb' && sudo apt-get install -y './kernvigil_1.0.0.rc2_all.deb' && ${enrollArg}sudo -u kernvigil kernvigil enroll --url '${url}' && sudo systemctl enable --now kernvigil.service`
    :distro==='pip'
      ?`python3 -m pip install --user '${RELEASE_BASE}/kernvigil-1.0.0rc2-py3-none-any.whl' && ${enrollArg}kernvigil --state ~/.local/share/kernvigil enroll --url '${url}' && nohup kernvigil --state ~/.local/share/kernvigil run >/tmp/kernvigil.log 2>&1 &`
      :`# Download kernvigil-install.sh below, share it with the user, and run:\nsh kernvigil-install.sh`
  const script=buildInstallScript(url,code)
  return <section>
    <h2><Download size={18}/> {stepLabel??'One-step endpoint installer'}</h2>
    <p className="muted">Download <code>kernvigil-install.sh</code> and share it with an authorized Linux user. Running it auto-detects Debian/Ubuntu or Fedora/Arch, installs the agent, enrolls with your one-time code, and starts monitoring.</p>
    <div className="actions">
      <button type="button" className="primary" onClick={()=>triggerDownload(script,'text/x-shellscript','kernvigil-install.sh')}><Download size={15}/> Download kernvigil-install.sh</button>
      <button type="button" onClick={()=>{void navigator.clipboard.writeText(oneStep);setCopied(true);setTimeout(()=>setCopied(false),2000)}}>{copied?'Copied!':'Copy command'}</button>
      <a className="btn" href={`${RELEASE_BASE}/kernvigil_1.0.0.rc2_all.deb`} target="_blank" rel="noreferrer">DEB</a>
      <a className="btn" href={`${RELEASE_BASE}/kernvigil-1.0.0rc2-py3-none-any.whl`} target="_blank" rel="noreferrer">Wheel</a>
      <a className="btn" href="https://github.com/0x5t4l1n/KernVigil/releases/tag/v1.0.0-rc.2" target="_blank" rel="noreferrer">All packages</a>
    </div>
    <label>Command preview <select value={distro} onChange={e=>setDistro(e.target.value as 'auto'|'deb'|'pip')}>
      <option value="auto">Universal auto-detect script (recommended)</option>
      <option value="pip">Fedora / Arch / Any Linux (Python wheel)</option>
      <option value="deb">Ubuntu / Debian (.deb + systemd)</option>
    </select></label>
    <pre className="evidence">{oneStep}</pre>
  </section>
}

type KeyEventItem = {id:number,kind:'press'|'release',key:string,code:string,at:string}
function Lab(){
  const [stats,setStats]=useState({count:0,backspaces:0,first:0,last:0,gaps:0,frequencies:{} as Record<string,number>,lastAt:''})
  const [text,setText]=useState('')
  const [events,setEvents]=useState<KeyEventItem[]>([])
  const [pressed,setPressed]=useState<Record<string,boolean>>({})
  const [mods,setMods]=useState({shift:false,ctrl:false,alt:false,meta:false})
  const [mode,setMode]=useState<'ready'|'running'|'paused'|'stopped'>('ready')
  const [active,setActive]=useState(false)
  const [latency,setLatency]=useState<number>()
  const [trial,setTrial]=useState(false)
  const cue=useRef<number|undefined>(undefined)
  const seq=useRef(0)
  const pad=useRef<HTMLDivElement>(null)

  const stampTime=()=>{
    const d=new Date()
    return d.toLocaleTimeString([],{hour12:false})+'.'+String(d.getMilliseconds()).padStart(3,'0')
  }

  function pushEvent(kind:'press'|'release',key:string,code:string){
    const at=stampTime()
    seq.current+=1
    const item:KeyEventItem={id:seq.current,kind,key,code,at}
    setEvents(prev=>[item,...prev].slice(0,30))
    return at
  }

  function observe(code:string, keyLabel=code.replace(/^Key/,''), physical=false){
    const stamp=performance.now()
    if(physical&&cue.current!==undefined){
      setLatency(Math.round(stamp-cue.current));cue.current=undefined;setTrial(false)
    }
    const at=pushEvent('press',keyLabel,code)
    setStats(s=>({
      count:s.count+1,
      backspaces:s.backspaces+(keyLabel==='Backspace'?1:0),
      first:s.first||stamp,
      last:stamp,
      gaps:s.gaps+(s.count?stamp-s.last:0),
      frequencies:{...s.frequencies,[code]:(s.frequencies[code]??0)+1},
      lastAt:at,
    }))
    if(keyLabel==='Backspace'){
      setText(t=>t.slice(0,-1))
    }else if(keyLabel==='Enter'){
      setText(t=>t+'\n')
    }else if(keyLabel===' '||keyLabel==='Space'){
      setText(t=>t+' ')
    }else if(keyLabel.length===1){
      setText(t=>t+keyLabel)
    }
  }

  function clearAll(){
    setStats({count:0,backspaces:0,first:0,last:0,gaps:0,frequencies:{},lastAt:''})
    setText('')
    setEvents([])
    setPressed({})
    setMods({shift:false,ctrl:false,alt:false,meta:false})
    setLatency(undefined)
    setTrial(false)
    cue.current=undefined
  }

  const codes=['QWERTYUIOP','ASDFGHJKL','ZXCVBNM'].map(row=>[...row].map(key=>'Key'+key))
  const extraKeys=['ShiftLeft','ControlLeft','AltLeft','Space','Enter','Backspace']
  const elapsedMin=stats.count>1?Math.max(1/60,(stats.last-stats.first)/60000):0
  const kpm=stats.count>1?Math.round(60000*(stats.count-1)/Math.max(1,stats.last-stats.first)):0
  const wpm=elapsedMin>0?Math.round((text.length/5)/elapsedMin):0
  const accuracy=stats.count>0?Math.max(0,Math.round(((stats.count-stats.backspaces)/stats.count)*100)):100
  const completedWords=text.endsWith(' ')||text.endsWith('\n')
    ?text.trim().split(/\s+/).filter(Boolean)
    :text.trim().split(/\s+/).filter(Boolean).slice(0,-1)
  const capturing=active&&(mode==='running'||mode==='ready')

  return <section>
    <h2><Terminal size={18}/> Keyboard diagnostics</h2>
    <p role="note" className="message">Consent notice: By starting or focusing the test pad, you consent to local-only capture of individual key presses, releases, and completed words inside this browser tab. Capturing stops immediately when the test pad loses focus, or when you click Pause or Stop. Nothing is stored or transmitted.</p>
    <div className="actions">
      <button type="button" className="primary" onClick={()=>{setMode('running');pad.current?.focus()}}>Start</button>
      <button type="button" onClick={()=>{setMode(m=>m==='paused'?'running':'paused');if(mode==='paused')pad.current?.focus()}}>{mode==='paused'?'Resume':'Pause'}</button>
      <button type="button" className="danger" onClick={()=>{setMode('stopped');setActive(false);setPressed({});pad.current?.blur()}}>Stop</button>
      <button type="button" onClick={clearAll}>Clear</button>
      <button type="button" onClick={()=>{setMode('running');setTrial(true);setLatency(undefined);pad.current?.focus();cue.current=performance.now()}}>Start response test</button>
      <button type="button" onClick={()=>observe('KeyA','A')}>Simulate A</button>
      <button type="button" onClick={clearAll}>Reset results</button>
    </div>
    <div
      ref={pad}
      className="pad"
      tabIndex={0}
      aria-label="Keyboard test pad"
      onFocus={()=>{setActive(true);if(mode==='stopped')setMode('running')}}
      onBlur={()=>{setActive(false);setPressed({});setMods({shift:false,ctrl:false,alt:false,meta:false});if(mode==='running')setMode('stopped')}}
      onKeyDown={e=>{
        if(e.key==='Escape'){e.currentTarget.blur();return}
        if(e.key==='Tab'||e.repeat||e.nativeEvent.isComposing)return
        if(!capturing)return
        e.preventDefault()
        const code=e.code||'Unknown'
        setPressed(p=>({...p,[code]:true}))
        setMods({shift:e.shiftKey,ctrl:e.ctrlKey,alt:e.altKey,meta:e.metaKey})
        observe(code,e.key,true)
      }}
      onKeyUp={e=>{
        if(e.key==='Tab')return
        const code=e.code||'Unknown'
        setPressed(p=>{const next={...p};delete next[code];return next})
        setMods({shift:e.shiftKey,ctrl:e.ctrlKey,alt:e.altKey,meta:e.metaKey})
        if(capturing)pushEvent('release',e.key,code)
      }}
    >
      {trial?'Press any key now…':mode==='paused'?'Paused — click Resume or Start to continue':capturing?'Test pad active — type here to inspect keys and words':'Stopped — click Start or focus the test pad to capture'}
    </div>
    <div className="chips" aria-label="Active modifiers">
      <span className={'chip'+(mods.shift?' active':'')}>Shift</span>
      <span className={'chip'+(mods.ctrl?' active':'')}>Ctrl</span>
      <span className={'chip'+(mods.alt?' active':'')}>Alt</span>
      <span className={'chip'+(mods.meta?' active':'')}>Meta</span>
    </div>
    <div aria-hidden="true">{[...codes,extraKeys].map((row,i)=><div className="keys" key={i}>{row.map(key=><span className={(stats.frequencies[key]?'tested ':'')+(pressed[key]?'key-active':'')} key={key}>{key.replace(/^Key/,'').replace('Left','')}</span>)}</div>)}</div>
    <div className="kv-grid">
      <div className="kv-item"><span>Presses</span><strong>{stats.count} presses</strong></div>
      <div className="kv-item"><span>Typing speed</span><strong>{kpm} keys/min · {wpm} WPM</strong></div>
      <div className="kv-item"><span>Accuracy</span><strong>{accuracy}%</strong></div>
      <div className="kv-item"><span>Last event</span><strong>{stats.lastAt||'None'}</strong></div>
    </div>
    {latency!==undefined&&<p role="status" className="message">Response latency: {latency} ms</p>}
    <div className="lab-grid">
      <div>
        <h3>Typed buffer</h3>
        <pre className="evidence">{text||'(focus the test pad and type…)'}</pre>
        <h3>Completed words ({completedWords.length})</h3>
        <div className="word-pills">{completedWords.length?completedWords.map((w,i)=><span className="word-pill" key={i}>{w}</span>):<span className="muted">Press Space or Enter after a word.</span>}</div>
      </div>
      <div>
        <h3>Press &amp; release events</h3>
        <Table rows={events.map(ev=>({at:ev.at,event:ev.kind,key:ev.key===' '?'Space':ev.key,code:ev.code}))} emptyText="No key events yet."/>
      </div>
    </div>
    <h3>Key frequency</h3>
    <Table rows={Object.entries(stats.frequencies).map(([key,count])=>({key,count}))} emptyText="No keys tested yet."/>
  </section>
}

const fields=(form:FormEvent<HTMLFormElement>)=>{form.preventDefault();return new FormData(form.currentTarget)}

function App(){
  const [session,setSession]=useState<Session>()
  const [search,setSearch]=useState('')
  const [route,setRoute]=useState(location.hash.slice(1)||'overview')
  const [theme,setTheme]=useState(localStorage.getItem('kernvigil-theme')??'system')
  const [result,setResult]=useState<{path:string,data:unknown}>()
  const [related,setRelated]=useState<{groups:Row[],policies:Row[]}>({groups:[],policies:[]})
  const [error,setError]=useState('')
  const [notice,setNotice]=useState('')
  const [inviteCode,setInviteCode]=useState<string>()
  const [showInstaller,setShowInstaller]=useState(false)
  const [statusFilter,setStatusFilter]=useState<'all'|'online'|'offline'|'revoked'>('all')
  const [groupFilter,setGroupFilter]=useState('')
  const [sortBy,setSortBy]=useState<'last_seen'|'name'|'os'>('last_seen')
  const [pageNum,setPageNum]=useState(1)
  const [selected,setSelected]=useState<string[]>([])
  const [alertStatus,setAlertStatus]=useState<'all'|'open'|'acknowledged'|'resolved'>('all')
  const [eventCat,setEventCat]=useState<string>('all')
  const [generation,refresh]=useState(0)
  const [busy,setBusy]=useState(false)

  useEffect(()=>{const change=()=>{setRoute(location.hash.slice(1)||'overview');setNotice('');setError('');setPageNum(1);setSelected([])};window.addEventListener('hashchange',change);return ()=>window.removeEventListener('hashchange',change)},[])
  useEffect(()=>{document.documentElement.dataset.theme=theme;localStorage.setItem('kernvigil-theme',theme)},[theme])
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
      if(answer.code)setInviteCode(answer.code)
      setNotice(answer.code?'Enrollment code (expires in 15 minutes): '+answer.code:answer.token?'New device credential: '+answer.token:'Change saved.')
      refresh(n=>n+1)
      if(path.endsWith('/remove'))location.hash='endpoints'
    }catch(e){setError((e as Error).message)}finally{setBusy(false)}
  }

  const data=result?.path===route?result.data:undefined
  const options=(rows:Row[])=>rows.map(row=><option key={row.id} value={String(row.id)}>{row.name}</option>)

  function content():ReactNode{
    if(page==='setup'){
      if(!session)return <section><p className="muted">Checking local session…</p></section>
      if(!session.signedIn)return <section className="unlock-card">
        <h2><Lock size={18}/> Connect KernVigil Admin</h2>
        <p className="muted">Enter your local unlock code from <code>~/.config/kernvigil-admin/unlock</code> to manage your deployment.</p>
        <form className="form-grid" onSubmit={e=>{const f=fields(e);setError('');void local<Session>('/local/session','POST',{code:f.get('code')}).then(setSession).catch(e=>setError(e.message))}}>
          <label className="full">Local unlock code <input name="code" type="password" required autoComplete="off" placeholder="Paste 64-character hex unlock code"/></label>
          <div><button className="primary">Unlock Admin</button></div>
        </form>
      </section>
      return <>
        <section>
          <h2><Cloud size={18}/> Connect KernVigil Admin</h2>
          <ol className="setup-list">
            <li>Create your D1 database and apply Worker migrations.</li>
            <li>Deploy the Worker and configure Access Service Auth (leave Access fields blank in local dev mode).</li>
            <li>Test and save the connection below, then enroll an endpoint.</li>
          </ol>
          <form className="form-grid" onSubmit={e=>{
            const f=fields(e);setBusy(true);setError('')
            void local<{configured:boolean,url:string}>('/local/connection','POST',{url:f.get('url'),clientId:f.get('clientId'),clientSecret:f.get('clientSecret')})
              .then(value=>{setRoute('setup');setSession({signedIn:true,...value});setNotice('Worker, Access and D1 checks passed.')})
              .catch(e=>setError(e.message)).finally(()=>setBusy(false))
          }}>
            <label className="full">Worker URL <input type="url" name="url" required defaultValue={session.url} placeholder="https://kernvigil.example.com or http://127.0.0.1:8787"/></label>
            <label>Access client ID <input name="clientId" autoComplete="off" placeholder="Optional in local dev"/></label>
            <label>Access client secret <input type="password" name="clientSecret" autoComplete="off" placeholder="Optional in local dev"/></label>
            <div className="full"><button className="primary" disabled={busy}>Test and save connection</button></div>
          </form>
        </section>
        {session.configured&&<>
          <section>
            <h2><Laptop size={18}/> Enroll the first endpoint</h2>
            <form className="form-grid" onSubmit={e=>{
              const f=fields(e)
              void (async()=>{
                setBusy(true);setError('');setNotice('')
                try{
                  await api('settings','PATCH',{telemetryDays:Number(f.get('telemetry')),auditDays:Number(f.get('audit'))})
                  const enabled=f.getAll('enabled')
                  const excluded=String(f.get('excluded')??'').split(',').map(s=>s.trim()).filter(Boolean)
                  const startH=f.get('startHour'), endH=f.get('endHour')
                  const schedule=startH!==''&&endH!==''&&startH!==null&&endH!==null?{startHour:Number(startH),endHour:Number(endH)}:undefined
                  const policy=await api<{id:string}>('policies','POST',{name:'Setup '+crypto.randomUUID().slice(0,8),body:{...defaultPolicy,enabled,applications:String(f.get('applications')).split(',').map(s=>s.trim()).filter(Boolean),...(excluded.length?{excludedApplications:excluded}:{}),...(schedule?{schedule}:{})}})
                  const {code}=await api<{code:string}>('enrollment','POST',{policyId:policy.id,name:f.get('name')})
                  setInviteCode(code)
                  setNotice('Enrollment code (expires in 15 minutes): '+code)
                }catch(e){setError((e as Error).message)}finally{setBusy(false)}
              })()
            }}>
              <label>Device name <input name="name" required maxLength={100} placeholder="e.g. fedora-workstation"/></label>
              <label>Telemetry retention (days) <input name="telemetry" type="number" min={1} max={365} defaultValue={30} required/></label>
              <label>Audit retention (days) <input name="audit" type="number" min={1} max={365} defaultValue={90} required/></label>
              <fieldset className="full"><legend>Approved categories</legend>{['system','processes','packages','security','keyboard_activity','application_audit'].map(category=><label key={category} className="check"><input type="checkbox" name="enabled" value={category} defaultChecked={category==='system'}/>{category}</label>)}</fieldset>
              <p className="muted full">Keyboard activity monitoring records only aggregate counts, typing frequency, and active/idle duration after explicit endpoint consent.</p>
              <label className="full">Approved process names, comma separated (use <code>*</code> for top 100 running processes) <input name="applications" placeholder="e.g. * or firefox, code, chrome"/></label>
              <label>Excluded applications, comma separated <input name="excluded" placeholder="e.g. keepassxc, bitwarden"/></label>
              <label>Monitoring start hour (0–23) <input name="startHour" type="number" min={0} max={23} placeholder="0 (always)"/></label>
              <label>Monitoring end hour (0–23) <input name="endHour" type="number" min={0} max={23} placeholder="23"/></label>
              <div className="full"><button className="primary" disabled={busy}>Save settings and create enrollment code</button></div>
            </form>
          </section>
          <InstallerCard url={session.url} code={inviteCode} stepLabel="Share one-step endpoint installer"/>
        </>}
      </>
    }
    if(page==='demo')return <section><h2>Synthetic demonstration</h2><p className="muted">These examples are generated locally and never sent to a Worker.</p>
      <Table rows={[{endpoint:'Example workstation',public_ip:'198.51.100.24',online:1,cpu:'28%',memory:'44%'},{endpoint:'Example laptop',public_ip:'203.0.113.8',online:0,cpu:'Unavailable',memory:'Unavailable'}]} columns={{endpoint:'Endpoint',public_ip:'Public IP',online:'Status',cpu:'CPU',memory:'Memory'}}/>
    </section>
    if(page==='lab')return <Lab/>
    if(!title)return <section><p>Page unavailable.</p></section>
    if(data===undefined)return <section><p className="muted">{error?'Data unavailable.':'Loading…'}</p></section>
    const rows=data as Row[]
    if(page==='overview'){
      const view=data as Overview
      return <>
        <div className="stats">
          <div className="stat-card"><div className="stat-top"><span>Enrolled</span><Laptop size={16}/></div><strong>{view.fleet.total}</strong></div>
          <div className="stat-card"><div className="stat-top"><span>Online</span><CheckCircle2 size={16}/></div><strong>{view.fleet.online}</strong></div>
          <div className="stat-card"><div className="stat-top"><span>Offline</span><AlertTriangle size={16}/></div><strong>{view.fleet.total-view.fleet.online}</strong></div>
          <div className="stat-card"><div className="stat-top"><span>Open alerts</span><ShieldAlert size={16}/></div><strong>{view.alerts.active}</strong></div>
        </div>
        <Suspense fallback={<section>Loading chart…</section>}><Chart rows={view.metrics} title="Fleet CPU and memory averages (5-minute intervals)"/></Suspense>
        <section>
          <h2><Activity size={18}/> Telemetry received in the last 24 hours</h2>
          {view.events.length?<Table rows={view.events}/>:<div className="empty-state"><p>No telemetry received yet. Enroll an endpoint to begin monitoring.</p><a className="btn primary" href="#endpoints">Enroll an endpoint</a></div>}
        </section>
      </>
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
      return <>
        <section>
          <h2><Laptop size={18}/> {detail.device.name}</h2>
          <div className="kv-grid">
            <div className="kv-item"><span>Operating system</span><strong>{detail.device.os}</strong></div>
            <div className="kv-item"><span>Public IP</span><strong>{detail.device.public_ip??'Unavailable'}</strong></div>
            <div className="kv-item"><span>Agent version</span><strong>{detail.device.agent_version}</strong></div>
            <div className="kv-item"><span>Last heartbeat</span><strong>{time(detail.device.last_seen)}</strong></div>
          </div>
          <p className="message">{describePolicy(detail.device.policy_body)}</p>
          <details><summary>Technical policy JSON · {detail.device.policy_name}</summary>
            <pre className="evidence">{JSON.stringify(decode(detail.device.policy_body),null,2)}</pre></details>
          <form key={id} style={{marginTop:14}} onSubmit={e=>{const f=fields(e);void mutate(route,'PATCH',{policyId:f.get('policy'),groupId:f.get('group')||null})}}>
            <label>Policy <select name="policy" defaultValue={String(detail.device.policy_id)}>{options(related.policies)}</select></label>
            <label>Group <select name="group" defaultValue={String(detail.device.group_id??'')}><option value="">Ungrouped</option>{options(related.groups)}</select></label>
            <button className="primary" disabled={busy}>Save assignment</button>
          </form>
          <div className="actions">{['rotate','revoke','remove'].map(action=><button type="button" className={action==='remove'||action==='revoke'?'danger':''} key={action} disabled={busy||(action==='rotate'&&!!detail.device.revoked)} onClick={()=>{if(confirm(action+' endpoint '+detail.device.name+'?'))void mutate(route+'/'+action,'POST')}}>{action} endpoint</button>)}</div>
        </section>
        <Suspense fallback={<section>Loading chart…</section>}><Chart rows={detail.system}/></Suspense>
        {system&&<section>
          <h2><Cpu size={18}/> System health</h2>
          <div className="kv-grid">
            <div className="kv-item"><span>Kernel</span><strong>{system.kernel}</strong></div>
            <div className="kv-item"><span>CPU</span><strong>{system.cpuModel}</strong></div>
            <div className="kv-item"><span>Temperature</span><strong>{system.temperature!==null?system.temperature+' °C':'Unavailable'}</strong></div>
            <div className="kv-item"><span>Swap</span><strong>{system.swap}%</strong></div>
            <div className="kv-item"><span>Uptime</span><strong>{Math.floor(system.uptime/3600)}h {Math.floor((system.uptime%3600)/60)}m</strong></div>
            <div className="kv-item"><span>Firewall</span><strong>{system.firewall}</strong></div>
          </div>
          <h3>Disks</h3><Table rows={system.disks.map((d:{mount:string,total:number,used:number})=>({mount:d.mount,used:formatBytes(d.used),total:formatBytes(d.total)}))}/>
          <h3>Network throughput &amp; counters</h3><Table rows={[{uploadRate:rate('sentBytes')!==null?formatBytes(rate('sentBytes'))+'/s':'Unavailable',downloadRate:rate('receivedBytes')!==null?formatBytes(rate('receivedBytes'))+'/s':'Unavailable',uploaded:formatBytes(system.sentBytes),downloaded:formatBytes(system.receivedBytes),diskRead:formatBytes(system.readBytes),diskWrite:formatBytes(system.writeBytes)}]}/>
          <h3>Battery</h3><Table rows={system.battery?[{percent:system.battery.percent+'%',charging:system.battery.charging?'Yes':'No',health:system.battery.health!==null?Math.round(system.battery.health)+'%':'Unavailable'}]:[]} emptyText="No battery detected."/>
          <h3>System services</h3><Table rows={system.services}/>
        </section>}
        <section><h2>Approved processes</h2><Table rows={detail.processes.length?decode(detail.processes[0].body):[]} emptyText="No allowlisted processes running."/></section>
        <section>
          <h2><FileText size={18}/> Application audit</h2>
          <p className="muted">Sanitized plain-text activity for approved browsers and terminals (Firefox, Chrome, Chromium, Kitty, Konsole, Bash, Zsh). Credentials, passwords, and private communications are excluded.</p>
          <Table rows={(detail.appAudit??[]).flatMap(row=>((decode(row.body) as Row[]).map(item=>({observed:row.observed,...item})))).slice(-25).reverse()} columns={{observed:'Observed',application:'Application',kind:'Type',summary:'Activity summary',durationSeconds:'Duration (s)'}} emptyText="No sanitized application audit records yet."/>
        </section>
        <section>
          <h2><Keyboard size={18}/> Keyboard activity</h2>
          <p className="muted">Aggregate metrics only (keystroke count, typing frequency, active and idle duration). Typed characters, passwords, and private communications are never recorded.</p>
          <Suspense fallback={<section>Loading chart…</section>}><Chart rows={detail.keyboard??[]} title="Historical keyboard activity" mode="keyboard"/></Suspense>
          <Table rows={(detail.keyboard??[]).slice(-10).reverse().map(row=>({observed:row.observed,...decode(row.body)}))} columns={{observed:'Observed',keystrokes:'Keystrokes',typingFrequency:'Keys/min',mouseClicks:'Mouse clicks',mouseMoves:'Mouse moves',activeSeconds:'Active (s)',idleSeconds:'Idle (s)',sessionType:'Session'}} emptyText="No aggregate input activity recorded yet."/>
        </section>
        <section><h2>Package inventory</h2>{!!packageSnapshot.length&&<p className="muted">{packageSnapshot.length} of {decode(packageSnapshot[0].body).parts} inventory parts · Available updates: {decode(packageSnapshot[0].body).availableUpdates??'Unavailable'} · Security updates: {decode(packageSnapshot[0].body).securityUpdates??'Unavailable'}</p>}<Table rows={packageSnapshot.flatMap(row=>decode(row.body).items)} emptyText="Package collection is not enabled on this policy."/></section>
        <section><h2>Security events</h2><Table rows={detail.security} columns={{observed:'Observed',body:'Evidence',status:'Investigation'}} emptyText="No security events recorded."/></section>
      </>
    }
    if(page==='endpoints') {
      const term=search.trim().toLowerCase()
      const counts={
        all:rows.length,
        online:rows.filter(r=>!!r.online).length,
        offline:rows.filter(r=>!r.online&&!r.revoked).length,
        revoked:rows.filter(r=>!!r.revoked).length,
      }
      const filtered=rows
        .filter(row=>statusFilter==='all'?!0:statusFilter==='online'?!!row.online:statusFilter==='revoked'?!!row.revoked:(!row.online&&!row.revoked))
        .filter(row=>!groupFilter||String(row.group_id??'')===groupFilter)
        .filter(row=>!term||[row.name,row.os,row.public_ip,row.device_group,row.policy_name].some(v=>String(v??'').toLowerCase().includes(term)))
        .slice()
        .sort((a,b)=>sortBy==='name'?String(a.name).localeCompare(String(b.name)):sortBy==='os'?String(a.os).localeCompare(String(b.os)):Number(b.last_seen??0)-Number(a.last_seen??0))
      const pageSize=25
      const currentPage=Math.min(pageNum,Math.max(1,Math.ceil(filtered.length/pageSize)))
      const paged=filtered.slice((currentPage-1)*pageSize,currentPage*pageSize)
      const allPagedIds=paged.map(r=>String(r.id))
      const allChecked=paged.length>0&&allPagedIds.every(eid=>selected.includes(eid))
      async function bulkAssign(policyId:string,groupId:string|null){
        setBusy(true);setError('');setNotice('')
        try{
          await Promise.all(selected.map(eid=>api('endpoints/'+eid,'PATCH',{policyId,groupId})))
          setNotice(`Updated ${selected.length} endpoint(s).`)
          setSelected([])
          refresh(n=>n+1)
        }catch(e){setError((e as Error).message)}finally{setBusy(false)}
      }
      return <>
        <section>
          <div className="toolbar">
            <form style={{marginBottom:0}} onSubmit={e=>{const f=fields(e);void mutate('enrollment','POST',{policyId:f.get('policy')})}}>
              <label>Enrollment policy <select name="policy">{options(related.policies)}</select></label>
              <button className="primary" disabled={busy||!related.policies.length}>Create one-time code</button>
            </form>
            <button type="button" onClick={()=>setShowInstaller(v=>!v)}>{(showInstaller||inviteCode)?'Hide installer':'One-step installer'}</button>
          </div>
          <div className="toolbar">
            <div className="chips" role="group" aria-label="Status filter">
              {(['all','online','offline','revoked'] as const).map(st=><button type="button" key={st} className={'chip'+(statusFilter===st?' active':'')} onClick={()=>{setStatusFilter(st);setPageNum(1)}}>{st[0].toUpperCase()+st.slice(1)} ({counts[st]})</button>)}
            </div>
            <div className="actions" style={{marginBottom:0}}>
              <label>Filter endpoints <input type="search" value={search} onChange={e=>{setSearch(e.target.value);setPageNum(1)}} placeholder="Name, OS, IP, group, or policy"/></label>
              <label>Group <select value={groupFilter} onChange={e=>{setGroupFilter(e.target.value);setPageNum(1)}}><option value="">All groups</option>{options(related.groups)}</select></label>
              <label>Sort <select value={sortBy} onChange={e=>setSortBy(e.target.value as 'last_seen'|'name'|'os')}><option value="last_seen">Last heartbeat</option><option value="name">Name</option><option value="os">OS</option></select></label>
            </div>
          </div>
          {selected.length>0&&<form className="bulk-bar" onSubmit={e=>{const f=fields(e);void bulkAssign(String(f.get('policy')),f.get('group')?String(f.get('group')):null)}}>
            <strong>{selected.length} selected</strong>
            <label>Policy <select name="policy">{options(related.policies)}</select></label>
            <label>Group <select name="group"><option value="">Ungrouped</option>{options(related.groups)}</select></label>
            <button className="primary" disabled={busy}>Apply to selected</button>
            <button type="button" onClick={()=>setSelected([])}>Clear</button>
          </form>}
          {!paged.length?<div className="empty-state"><p>No endpoints match the current filters.</p></div>:<div className="scroll"><table>
            <thead><tr>
              <th><input type="checkbox" aria-label="Select all on page" checked={allChecked} onChange={e=>setSelected(e.target.checked?[...new Set([...selected,...allPagedIds])]:selected.filter(eid=>!allPagedIds.includes(eid)))}/></th>
              <th>Device</th><th>Public IP</th><th>OS</th><th>Agent</th><th>Status</th><th>Last heartbeat</th><th>Group</th><th>Policy</th>
            </tr></thead>
            <tbody>{paged.map(row=>{
              const eid=String(row.id)
              return <tr key={eid}>
                <td><input type="checkbox" aria-label={`Select ${row.name}`} checked={selected.includes(eid)} onChange={e=>setSelected(e.target.checked?[...selected,eid]:selected.filter(x=>x!==eid))}/></td>
                <td><a href={'#endpoints/'+eid}>{row.name}</a></td>
                <td>{row.public_ip??'Unavailable'}</td>
                <td>{row.os}</td>
                <td>{row.agent_version}</td>
                <td><span className={'badge '+(row.online?'ok':row.revoked?'danger':'warn')}>{row.online?'Online':row.revoked?'Revoked':'Offline'}</span></td>
                <td>{time(row.last_seen)}</td>
                <td>{row.device_group??'Unavailable'}</td>
                <td>{row.policy_name}</td>
              </tr>
            })}</tbody>
          </table></div>}
          <Pager total={filtered.length} pageNum={currentPage} size={pageSize} onPage={setPageNum}/>
        </section>
        {(showInstaller||inviteCode)&&<InstallerCard url={session?.url} code={inviteCode}/>}
      </>
    }
    if(page==='groups'||page==='policies')return <section>
      <form className="form-grid" onSubmit={e=>{
        const f=fields(e)
        try{void mutate(page,'POST',{name:f.get('name'),...(page==='policies'?{body:decode(f.get('policy'))}:{})})}
        catch{setError('Enter a valid JSON collection policy.')}
      }}>
        <label className="full">Name <input name="name" required maxLength={100} placeholder={page==='groups'?'e.g. Engineering Laptops':'e.g. Workstation Standard'}/></label>
        {page==='policies'&&<label className="full">Collection policy JSON <textarea name="policy" defaultValue={JSON.stringify(defaultPolicy,null,2)} rows={9}/></label>}
        <div className="full"><button className="primary" disabled={busy}>Create {page==='groups'?'group':'policy'}</button></div>
      </form>
      {page==='policies'
        ?<Table rows={rows.map(r=>({name:r.name,summary:describePolicy(r.body)}))} columns={{name:'Policy',summary:'Plain-English Summary'}}/>
        :<Table rows={rows}/>}
    </section>
    if(page==='keyboard'){
      const term=search.trim().toLowerCase()
      const parsed=rows.map(row=>({endpoint:row.endpoint,observed:row.observed,...decode(row.body)}))
        .filter(r=>!term||String(r.endpoint??'').toLowerCase().includes(term))
      const totalKeys=parsed.reduce((a,r)=>a+Number(r.keystrokes??0),0)
      const totalClicks=parsed.reduce((a,r)=>a+Number(r.mouseClicks??0),0)
      const totalActive=parsed.reduce((a,r)=>a+Number(r.activeSeconds??0),0)
      const totalIdle=parsed.reduce((a,r)=>a+Number(r.idleSeconds??0),0)
      const pageSize=25, currentPage=Math.min(pageNum,Math.max(1,Math.ceil(parsed.length/pageSize)))
      const paged=parsed.slice((currentPage-1)*pageSize,currentPage*pageSize)
      return <>
        <p role="note" className="message">Monitoring notice: KernVigil collects only aggregate keyboard and mouse activity statistics (keystroke counts, typing frequency, mouse clicks/moves, active duration, and idle time) after explicit endpoint consent. Typed characters, passwords, authentication codes, and private communications are never captured.</p>
        {totalKeys===0&&parsed.length>0&&<p className="message">No keystrokes counted yet. If you are typing on the endpoint and counts remain 0, ensure the agent user has read permission on <code>/dev/input/event*</code> (on Fedora/Linux: <code>sudo usermod -aG input $USER</code>). Individual key names are never collected globally — use <a href="#lab">Input Lab</a> to see individual key presses while focused.</p>}
        <div className="stats">
          <div className="stat-card"><div className="stat-top"><span>Total keystrokes</span><Keyboard size={16}/></div><strong>{totalKeys}</strong></div>
          <div className="stat-card"><div className="stat-top"><span>Mouse clicks</span><Activity size={16}/></div><strong>{totalClicks}</strong></div>
          <div className="stat-card"><div className="stat-top"><span>Active duration</span><CheckCircle2 size={16}/></div><strong>{totalActive} s</strong></div>
          <div className="stat-card"><div className="stat-top"><span>Idle duration</span><AlertTriangle size={16}/></div><strong>{totalIdle} s</strong></div>
        </div>
        <section>
          <label>Filter by endpoint <input type="search" value={search} onChange={e=>{setSearch(e.target.value);setPageNum(1)}} placeholder="Filter by endpoint name"/></label>
          <Table rows={paged} columns={{endpoint:'Endpoint',observed:'Observed',keystrokes:'Keystrokes',typingFrequency:'Keys/min',mouseClicks:'Mouse clicks',mouseMoves:'Mouse moves',activeSeconds:'Active (s)',idleSeconds:'Idle (s)',sessionType:'Session'}} emptyText="No aggregate input activity recorded yet."/>
          <Pager total={parsed.length} pageNum={currentPage} size={pageSize} onPage={setPageNum}/>
        </section>
      </>
    }
    if(page==='app_audit'){
      const term=search.trim().toLowerCase()
      const flat=rows.flatMap(row=>(decode(row.body) as Row[]).map((item):Row=>({endpoint:row.endpoint??null,observed:row.observed??null,...item})))
        .filter(r=>!term||[r.endpoint,r.application,r.kind,r.summary].some(v=>String(v??'').toLowerCase().includes(term)))
      const pageSize=25, currentPage=Math.min(pageNum,Math.max(1,Math.ceil(flat.length/pageSize)))
      const paged=flat.slice((currentPage-1)*pageSize,currentPage*pageSize)
      return <>
        <p role="note" className="message">Audit notice: Displays sanitized plain-text activity for approved browsers and terminals (Firefox, Chrome, Chromium, Kitty, Konsole, Bash, Zsh) after explicit endpoint consent. Passwords, tokens, private communications, and raw keystrokes are excluded.</p>
        <section>
          <label>Filter audit records <input type="search" value={search} onChange={e=>{setSearch(e.target.value);setPageNum(1)}} placeholder="Endpoint, application, type, or summary"/></label>
          <Table rows={paged} columns={{endpoint:'Endpoint',observed:'Observed',application:'Application',kind:'Type',summary:'Plain-text activity',durationSeconds:'Duration (s)'}} emptyText="No sanitized application audit records yet."/>
          <Pager total={flat.length} pageNum={currentPage} size={pageSize} onPage={setPageNum}/>
        </section>
      </>
    }
    if(page==='settings')return <section><form className="form-grid" key={`${rows[0]?.telemetry_days}-${rows[0]?.audit_days}-${rows[0]?.keyboard_days}-${rows[0]?.audit_events_days}`} onSubmit={e=>{const f=fields(e);void mutate(page,'PATCH',{telemetryDays:Number(f.get('telemetry')),auditDays:Number(f.get('audit')),keyboardDays:Number(f.get('keyboard')),auditEventsDays:Number(f.get('auditEvents'))})}}>
      <label>Telemetry retention (days) <input required name="telemetry" type="number" min={1} max={365} defaultValue={rows[0]?.telemetry_days??30}/></label>
      <label>Audit retention (days) <input required name="audit" type="number" min={1} max={365} defaultValue={rows[0]?.audit_days??90}/></label>
      <label>Keyboard activity retention (days) <input required name="keyboard" type="number" min={1} max={365} defaultValue={rows[0]?.keyboard_days??30}/></label>
      <label>Application audit retention (days) <input required name="auditEvents" type="number" min={1} max={365} defaultValue={rows[0]?.audit_events_days??30}/></label>
      <div className="full"><button className="primary" disabled={busy}>Save retention</button></div>
    </form></section>
    if(page==='configuration'){
      const config=data as {environment:string,accessConfigured:boolean,schemaVersion:number}
      return <section><div className="kv-grid">
        <div className="kv-item"><span>Environment</span><strong>{config.environment}</strong></div>
        <div className="kv-item"><span>Cloudflare Access</span><strong>{config.accessConfigured?'Configured':'Missing'}</strong></div>
        <div className="kv-item"><span>Contract version</span><strong>v{config.schemaVersion}</strong></div>
      </div></section>
    }
    if(['events','alerts','rules'].includes(page)){
      const term=search.trim().toLowerCase()
      const visible=page==='alerts'
        ?rows.filter(row=>(alertStatus==='all'||row.status===alertStatus)&&(!term||[row.explanation,row.endpoint,row.severity,row.status].some(v=>String(v??'').toLowerCase().includes(term))))
        :page==='events'
          ?rows.filter(row=>eventCat==='all'||row.category===eventCat)
          :rows
      const pageSize=25, currentPage=Math.min(pageNum,Math.max(1,Math.ceil(visible.length/pageSize)))
      const paged=page==='rules'?visible:visible.slice((currentPage-1)*pageSize,currentPage*pageSize)
      return <section>
        {page==='alerts'&&<div className="toolbar"><div className="chips">{(['all','open','acknowledged','resolved'] as const).map(st=><button type="button" key={st} className={'chip'+(alertStatus===st?' active':'')} onClick={()=>{setAlertStatus(st);setPageNum(1)}}>{st[0].toUpperCase()+st.slice(1)}</button>)}</div><label>Filter alerts <input type='search' value={search} onChange={e=>{setSearch(e.target.value);setPageNum(1)}} placeholder='Severity, status, endpoint, or rule'/></label></div>}
        {page==='events'&&<div className="toolbar"><div className="chips">{['all','system','keyboard_activity','application_audit','processes','packages','security'].map(cat=><button type="button" key={cat} className={'chip'+(eventCat===cat?' active':'')} onClick={()=>{setEventCat(cat);setPageNum(1)}}>{cat==='all'?'All':cat.replaceAll('_',' ')}</button>)}</div><label>Search events <input type='search' value={search} onChange={e=>{setSearch(e.target.value);setPageNum(1)}} placeholder='Search by endpoint, category, or payload'/></label></div>}
        {!paged.length?<div className="empty-state"><p>No records yet.</p></div>:<ul className="feed">{paged.map(row=><li key={row.id}>
      <div><strong>{row.explanation??(row.category==='security'&&row.body?decode(row.body).signal:row.category?String(row.category).replaceAll('_',' '):row.id)}</strong>{row.endpoint&&<p className="muted">{row.endpoint} · {time(row.observed??row.created)}{row.severity?' · '+row.severity:''}</p>}
      {row.remediation&&<p className="muted">{row.remediation}</p>}{(row.evidence||row.body)&&<p className="evidence">{String(row.evidence??row.body)}</p>}</div>
      {page==='rules'?<div className="actions">
        <button disabled={busy} onClick={()=>void mutate(page+'/'+row.id,'PATCH',{enabled:!row.enabled})}>{row.enabled?'Disable':'Enable'}</button>
        {['authentication_failures','security_updates','resource_pressure'].includes(String(row.id))&&
          <form onSubmit={e=>{const f=fields(e);void mutate(page+'/'+row.id,'PATCH',{enabled:!!row.enabled,threshold:f.get('threshold')?Number(f.get('threshold')):null})}}>
          <label>Threshold <input name="threshold" type="number" min={1} max={row.id==='resource_pressure'?100:100000} defaultValue={row.threshold??''} placeholder="Default"/></label><button className="primary" disabled={busy}>Save threshold</button></form>}
      </div>:
        (page==='alerts'||row.category==='security')?<label>Status <select disabled={busy} value={String(row.status)} onChange={e=>void mutate(page+'/'+row.id,'PATCH',{status:e.target.value})}>
          {(page==='alerts'?['open','acknowledged','resolved']:['new','investigating','closed']).map(status=><option key={status}>{status}</option>)}</select></label>:<span className="badge ok">Recorded</span>}
    </li>)}</ul>}
        {page!=='rules'&&<Pager total={visible.length} pageNum={currentPage} size={pageSize} onPage={setPageNum}/>}
      </section>
    }
    if(page==='reports'){
      return <section><div className="actions"><button className="primary" disabled={!rows.length} onClick={()=>{
        const csv=['category,observations,endpoints',...rows.map(row=>[row.category,row.observations,row.endpoints].join(','))].join(String.fromCharCode(10))
        triggerDownload(csv,'text/csv','kernvigil-report.csv')
      }}>Export aggregate CSV</button><button disabled={!rows.length} onClick={()=>{
        triggerDownload(JSON.stringify(rows,null,2),'application/json','kernvigil-report.json')
      }}>Export aggregate JSON</button></div><Table rows={rows}/></section>
    }
    return <section><Table rows={rows}/></section>
  }

  return <div className="shell"><aside>
    <a className="brand" href="#overview"><ShieldCheck size={22}/> KernVigil</a>
    <nav aria-label="Administration">{navGroups.map(group=>{
      const visible=group.keys.filter(key=>session?.configured||key==='setup')
      if(!visible.length)return null
      return <div key={group.label}><div className="nav-group">{group.label}</div>{visible.map(key=><a key={key} href={'#'+key} aria-current={page===key?'page':undefined}>{navIcons[key]} {pages[key]}</a>)}</div>
    })}</nav>
    <div className="aside-foot">
      {session?.configured&&<div className="conn-pill" title={session.url}><span className="dot ok"/><span>{session.url}</span></div>}
      <label className="theme">Theme <select value={theme} onChange={e=>setTheme(e.target.value)}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>
    </div>
  </aside><main><header>
    <div className="header-title"><Activity size={20} aria-hidden="true"/><h1>{title??'Page unavailable'}</h1></div>
    {session?.configured&&<div className="header-actions">
      <button type="button" onClick={()=>refresh(n=>n+1)}><RefreshCw size={14}/> Refresh</button>
      <a className="btn primary" href="#endpoints">+ Enroll device</a>
    </div>}
  </header>
    {error&&<p role="alert" className="message alert">{error}</p>}{notice&&<p role="status" className="message">{notice}</p>}{content()}
  </main></div>
}
createRoot(document.getElementById('root')!).render(<App/>)
