import {expect,test} from '@playwright/test'

const worker=process.env.AEGIS_WORKER_URL!

test('operator enrolls a synthetic endpoint and checks the live dashboard',async({page,request},testInfo)=>{
  await page.goto('/')
  await expect(page.getByText('Connect AegisTrace Admin')).toBeVisible()
  await page.getByLabel('Local unlock code').fill('synthetic-test-unlock')
  await page.getByRole('button',{name:'Unlock Admin'}).click()
  await page.getByLabel('Worker URL').fill(worker)
  await page.getByRole('button',{name:'Test and save connection'}).click()
  await expect(page.getByText('Worker, Access and D1 checks passed.')).toBeVisible()
  await page.getByRole('link',{name:'Policies',exact:true}).click()
  await expect(page.getByRole('heading',{name:'Policies'})).toBeVisible()
  await page.getByLabel('Name',{exact:true}).fill('Workstation Policy')
  await page.getByRole('button',{name:'Create policy'}).click()
  await expect(page.getByText('Change saved.')).toBeVisible()
  await page.getByRole('link',{name:'Endpoints',exact:true}).click()
  await page.getByRole('button',{name:'Create one-time code'}).click()
  const code=(await page.getByRole('status').innerText()).split(' ').at(-1)
  const endpoint='Test endpoint '+crypto.randomUUID().slice(0,8)
  const enroll=await request.post(worker+'/api/v1/enroll',{data:{code,name:endpoint,os:'Synthetic Linux',agentVersion:'1.0.0-rc.1'}})
  expect(enroll.status()).toBe(201)
  const {token,id}=await enroll.json()
  const replay=await request.post(worker+'/api/v1/enroll',{data:{code,name:endpoint,os:'Synthetic Linux',agentVersion:'1.0.0-rc.1'}})
  expect(replay.status()).toBe(403)
  const headers={Authorization:'Bearer '+token}
  expect((await request.post(worker+'/api/v1/device/heartbeat',{headers,data:{agentVersion:'1.0.0-rc.1'}})).status()).toBe(200)
  const metric={version:1,id:crypto.randomUUID(),at:new Date().toISOString(),category:'system',data:{kernel:'test',cpuModel:'test',cpu:96,memory:10,swap:0,temperature:null,disks:[],readBytes:0,writeBytes:0,sentBytes:0,receivedBytes:0,uptime:42,battery:null,firewall:'unavailable',services:[]}}
  expect((await request.post(worker+'/api/v1/device/telemetry',{headers,data:{events:[{...metric,rawInput:'test'}]}})).status()).toBe(400)
  for(let i=0;i<2;i++)expect((await request.post(worker+'/api/v1/device/telemetry',{headers,data:{events:[metric]}})).status()).toBe(200)
  await page.reload()
  await page.getByLabel('Filter endpoints').fill(endpoint)
  await page.getByRole('link',{name:endpoint}).click()
  await expect(page.getByRole('heading',{name:endpoint})).toBeVisible()
  await expect(page.getByRole('heading',{name:'System health'})).toBeVisible()
  await page.screenshot({path:testInfo.outputPath('dashboard-device.png'),fullPage:true})
  await page.getByRole('link',{name:'Reports',exact:true}).click()
  await expect(page.getByRole('button',{name:'Export aggregate CSV'})).toBeEnabled()
  await expect(page.getByRole('button',{name:'Export aggregate JSON'})).toBeEnabled()
  const alerts=await request.get(worker+'/api/v1/admin/alerts')
  expect((await alerts.json()).filter((row:{device_id:string})=>row.device_id===id)).toHaveLength(1)
  await page.getByLabel('Theme').selectOption('dark')
  await expect(page.locator('html')).toHaveAttribute('data-theme','dark')
  await page.setViewportSize({width:375,height:800})
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(375)
  await page.getByRole('link',{name:'Input Lab'}).click()
  await page.getByLabel('Keyboard test pad').focus()
  await page.keyboard.press('KeyQ')
  await expect(page.getByText(/1 presses/)).toBeVisible()
  await page.getByRole('button',{name:'Start response test'}).click()
  await page.keyboard.press('KeyW')
  await expect(page.getByText(/Response latency:/)).toBeVisible()
  await page.getByRole('button',{name:'Reset results'}).click()
  await expect(page.getByText(/0 presses/)).toBeVisible()
  const adminHeaders={Origin:worker}
  const revoke=await request.post(worker+'/api/v1/admin/endpoints/'+id+'/revoke',{headers:adminHeaders})
  expect(revoke.status()).toBe(200)
  expect((await request.get(worker+'/api/v1/device/policy',{headers})).status()).toBe(401)
  expect((await request.post(worker+'/api/v1/device/telemetry',{headers,data:{events:[metric]}})).status()).toBe(401)
  expect((await request.post(worker+'/api/v1/admin/endpoints/'+id+'/remove',{headers:adminHeaders})).status()).toBe(200)
})

test('scheduled maintenance executes against migrated D1',async({request})=>{
  const response=await request.get(worker+'/cdn-cgi/local/scheduled')
  expect(response.status()).toBe(200)
})

test('local proxy blocks anonymous access, DNS rebinding, and cross-origin requests',async({request})=>{
  expect((await request.get('/api/v1/admin/overview')).status()).toBe(401)
  expect((await request.get('/local/session',{headers:{Host:'evil.test:8080'}})).status()).toBe(403)
  expect((await request.get('/local/session',{headers:{Origin:'https://example.test'}})).status()).toBe(403)
  expect((await request.post('/local/session',{data:{code:'synthetic-test-unlock'}})).status()).toBe(403)
  expect((await request.get(worker+'/')).status()).toBe(404)
})

test('named enrollment binds the approved identity and enforces rate limits',async({request})=>{
  const origin={Origin:worker}
  const approval=await request.post(worker+'/api/v1/admin/enrollment',{headers:origin,data:{policyId:'default',name:'Approved test name'}})
  expect(approval.status()).toBe(201)
  const {code}=await approval.json()
  const enrollment=await request.post(worker+'/api/v1/enroll',{data:{code,name:'Unapproved override',os:'Synthetic Linux',agentVersion:'1.0.0-rc.1'}})
  expect(enrollment.status()).toBe(201)
  const {token,id}=await enrollment.json()
  try{
    const device=await request.get(worker+'/api/v1/admin/endpoints/'+id)
    expect((await device.json()).device.name).toBe('Approved test name')
    const headers={Authorization:'Bearer '+token}
    const responses=await Promise.all(Array.from({length:15},()=>request.get(worker+'/api/v1/device/policy',{headers})))
    expect(responses.some(response=>response.status()===429)).toBeTruthy()
    const cross=await request.post(worker+'/api/v1/admin/endpoints/'+id+'/revoke',{headers:{...headers,Origin:'https://unrelated.test'}})
    expect(cross.status()).toBe(403)
  }finally{
    expect((await request.post(worker+'/api/v1/admin/endpoints/'+id+'/remove',{headers:origin})).status()).toBe(200)
  }
})
