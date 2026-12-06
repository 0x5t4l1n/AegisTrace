import {createServer} from 'node:http'
import {randomBytes,timingSafeEqual} from 'node:crypto'
import {mkdir,readFile,rename,writeFile} from 'node:fs/promises'
import {homedir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'

const directory=process.env.KERNVIGIL_ADMIN_STATE || join(homedir(),'.config','kernvigil-admin')
const assets=fileURLToPath(new URL('../dashboard/dist/',import.meta.url))
const port=Number(process.env.KERNVIGIL_ADMIN_PORT??8080)
if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid KERNVIGIL_ADMIN_PORT')
const local='http://127.0.0.1:'+port
const allowedHosts=new Set(['127.0.0.1:'+port,'localhost:'+port])
const development=process.env.KERNVIGIL_ADMIN_DEV==='1'
const random=()=>randomBytes(32).toString('hex')
const sessions=new Map()
process.umask(0o077)
await mkdir(directory,{recursive:true,mode:0o700})
const unlockFile=join(directory,'unlock')
try{await writeFile(unlockFile,random(),{flag:'wx',mode:0o600})}
catch(error){if(error.code!=='EEXIST')throw error}
const unlock=(await readFile(unlockFile,'utf8')).trim()
const configFile=join(directory,'connection.json')
let current=await readFile(configFile,'utf8').then(JSON.parse).catch(error=>{
  if(error.code==='ENOENT')return null
  throw error
})
function origin(value){
  const url=new URL(value)
  if(url.username||url.password||url.pathname!=='/'||url.search||url.hash)throw new Error('Enter a Worker origin without a path.')
  if(url.protocol!=='https:'&&!(development&&(url.hostname==='127.0.0.1'||url.hostname==='localhost')))throw new Error('Enter an HTTPS Worker origin.')
  return url.origin
}
function equal(a,b){
  return typeof a==='string'&&a.length===b.length&&Buffer.byteLength(a)===Buffer.byteLength(b)&&
    timingSafeEqual(Buffer.from(a),Buffer.from(b))
}
async function body(request){
  if(request.headers['content-type']?.split(';')[0]!=='application/json')throw new Error('JSON is required.')
  let size=0
  const chunks=[]
  for await(const chunk of request){
    size+=chunk.length
    if(size>65536)throw new Error('Request body is too large.')
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString())
}
async function upstream(config,path,method='GET',data){
  const target=origin(config.url)
  const url=new URL(path,target)
  if(url.origin!==target)throw new Error('Invalid Worker route.')
  return fetch(url,{method,redirect:'manual',signal:AbortSignal.timeout(12000),headers:{
    'Content-Type':'application/json',Origin:target,
    ...(config.clientId?{'CF-Access-Client-Id':config.clientId,'CF-Access-Client-Secret':config.clientSecret}:{}),
  },body:data===undefined?undefined:JSON.stringify(data)})
}
const types={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}
const server=createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('Referrer-Policy','no-referrer')
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
  const json=(status,value)=>{res.writeHead(status,{'Content-Type':'application/json'});res.end(JSON.stringify(value))}
  const host=req.headers.host
  if(!host||!allowedHosts.has(host))return json(403,{error:'Invalid host'})
  const expectedOrigin='http://'+host
  if(req.headers['sec-fetch-site']==='cross-site'||(req.headers.origin&&req.headers.origin!==expectedOrigin))return json(403,{error:'Invalid origin'})
  const method=req.method
  const write=method!=='GET'&&method!=='HEAD'
  if(write&&(req.headers.origin!==expectedOrigin||req.headers['x-kernvigil-local']!=='1'))return json(403,{error:'Same-origin request required'})
  const {pathname,search}=new URL(req.url,expectedOrigin)
  if(pathname==='/health'&&method==='GET')return json(200,{status:'ok'})
  const match=req.headers.cookie?.match(/(?:^|; )kernvigil_session=([a-f0-9]{64})(?:;|$)/)
  const signedIn=(sessions.get(match?.[1])??0)>Date.now()
  if(pathname==='/local/session'&&method==='GET')return json(200,{signedIn,configured:signedIn&&!!current,url:signedIn?current?.url:undefined})
  try{
    if(pathname==='/local/session'&&method==='POST'){
      const {code}=await body(req)
      if(!equal(code,unlock))return json(401,{error:'Invalid local unlock code'})
      const token=random()
      for(const [key,expiry] of sessions)if(expiry<=Date.now())sessions.delete(key)
      if(sessions.size>=32)sessions.delete(sessions.keys().next().value)
      sessions.set(token,Date.now()+8*3600000)
      res.setHeader('Set-Cookie','kernvigil_session='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800')
      return json(200,{signedIn:true,configured:!!current,url:current?.url})
    }
    if(pathname.startsWith('/local/')||pathname.startsWith('/api/')){
      if(!signedIn)return json(401,{error:'Unlock KernVigil Admin first'})
      if(pathname==='/local/connection'&&method==='POST'){
        const data=await body(req)
        const url=origin(data.url)
        if(typeof data.clientId!=='string'||typeof data.clientSecret!=='string')throw new Error('Provide Access credentials.')
        const config={url,clientId:data.clientId.trim(),clientSecret:data.clientSecret.trim()}
        if(url.startsWith('https:')&&![config.clientId,config.clientSecret].every(value=>/^[\x21-\x7e]{8,512}$/.test(value)))throw new Error('Provide a valid Access client ID and secret.')
        if(url.startsWith('http:')&&(config.clientId||config.clientSecret))throw new Error('Keep Access credentials out of development requests.')
        const health=await upstream(config,'/health')
        if(!health.ok||(await health.json()).version!==1)return json(502,{error:'Worker v1 health check failed'})
        const auth=await upstream(config,'/api/v1/admin/ready')
        if(!auth.ok)return json(auth.status===503?503:403,{error:auth.status===503?'Worker authorization or D1 is not ready. Apply the migrations and check Access settings.':'Access did not authorize the Admin credential.'})
        const staged=configFile+'.'+random()
        await writeFile(staged,JSON.stringify(config),{mode:0o600,flag:'wx'})
        await rename(staged,configFile)
        current=config
        return json(200,{configured:true,url})
      }
      if(!/^\/api\/v1\/admin\/[a-z0-9/_-]+$/.test(pathname)||!['GET','POST','PATCH'].includes(method))return json(404,{error:'Unknown local route'})
      if(!current)return json(409,{error:'Configure the Worker connection first'})
      const data=write&&req.headers['content-length']!=='0' ? await body(req):undefined
      const response=await upstream(current,pathname+search,method,data)
      if(response.status>=300&&response.status<400)return json(403,{error:'Worker Access authorization required'})
      if(!response.headers.get('content-type')?.includes('application/json'))return json(response.ok?502:response.status,{error:'Worker authorization or availability error'})
      return json(response.status,await response.json())
    }
    if(method!=='GET')return json(405,{error:'Method not supported'})
    const file=pathname==='/'?'index.html':/^\/assets\/[\w.-]+$/.test(pathname)?pathname.slice(1):null
    if(!file)return json(404,{error:'Not found'})
    const payload=await readFile(join(assets,file))
    res.writeHead(200,{'Content-Type':types[file.slice(file.lastIndexOf('.'))]??'application/octet-stream'})
    res.end(payload)
  }catch(error){
    if(error.code==='ENOENT')return json(404,{error:'Dashboard build is missing'})
    if(error instanceof SyntaxError)return json(400,{error:'Invalid JSON'})
    if(error.name==='TimeoutError'||error instanceof TypeError)return json(502,{error:'Could not connect to the Worker. Verify its URL and TLS configuration.'})
    return json(400,{error:'Request failed. Check the Worker URL, credentials, and local configuration permissions.'})
  }
})
server.requestTimeout=15000
server.listen(port,process.env.KERNVIGIL_ADMIN_CONTAINER==='1'?'0.0.0.0':'127.0.0.1',()=>{
  console.log('KernVigil Admin at '+local)
})
