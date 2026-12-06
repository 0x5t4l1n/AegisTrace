import {defineConfig} from '@playwright/test'
import {execFileSync} from 'node:child_process'
import {mkdtempSync,writeFileSync} from 'node:fs'
import {createServer} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

function freePort():Promise<number>{
  return new Promise((resolve,reject)=>{
    const server=createServer()
    server.unref()
    server.on('error',reject)
    server.listen(0,'127.0.0.1',()=>{
      const address=server.address()
      const port=typeof address==='object'&&address?address.port:0
      server.close(()=>resolve(port))
    })
  })
}

const workerPort=Number(process.env.KERNVIGIL_WORKER_PORT||await freePort())
const adminPort=Number(process.env.KERNVIGIL_ADMIN_PORT||await freePort())
process.env.KERNVIGIL_WORKER_PORT=String(workerPort)
process.env.KERNVIGIL_ADMIN_PORT=String(adminPort)
process.env.KERNVIGIL_WORKER_URL=`http://127.0.0.1:${workerPort}`

const state=process.env.KERNVIGIL_ADMIN_STATE||mkdtempSync(join(tmpdir(),'kernvigil-admin-test-'))
const d1State=process.env.KERNVIGIL_D1_STATE||mkdtempSync(join(tmpdir(),'kernvigil-d1-test-'))
if(!process.env.KERNVIGIL_ADMIN_STATE){
  process.env.KERNVIGIL_ADMIN_STATE=state
  process.env.KERNVIGIL_D1_STATE=d1State
  writeFileSync(join(state,'unlock'),'synthetic-test-unlock',{mode:0o600})
  execFileSync('npx',['wrangler','d1','migrations','apply','kernvigil-dev','--local','--persist-to',d1State],{
    stdio:'pipe',
    env:{...process.env,XDG_CONFIG_HOME:d1State},
  })
}

export default defineConfig({
  testDir:'./tests',
  testMatch:'*.spec.ts',
  use:{
    baseURL:`http://127.0.0.1:${adminPort}`,
    screenshot:'only-on-failure',
    trace:'retain-on-failure',
  },
  webServer:[
    {command:`npx wrangler dev --ip 127.0.0.1 --port ${workerPort} --persist-to ${d1State}`,url:`http://127.0.0.1:${workerPort}/health`,env:{XDG_CONFIG_HOME:d1State}},
    {command:'npm run admin',url:`http://127.0.0.1:${adminPort}/health`,env:{KERNVIGIL_ADMIN_DEV:'1',KERNVIGIL_ADMIN_STATE:state,KERNVIGIL_ADMIN_PORT:String(adminPort)}},
  ]
})
