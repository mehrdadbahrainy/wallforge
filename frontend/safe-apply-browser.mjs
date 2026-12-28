import { fixtureSession, refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {ruleRow,ruleSnapshot} from './firewall-fixture.mjs';
import { createServer } from 'node:http';
import { readFile,writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
const root=resolve('dist/wallforge/browser');const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server=createServer(async(req,res)=>{
 try { const f=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(f!==root&&!f.startsWith(root+'/')){res.writeHead(403);res.end();return;}
  const file=f===root?resolve(root,'index.html'):f;const data=await readFile(file);res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});res.end(data);
 }catch{res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}: {})});
const id='a'.repeat(48),before=['[ 1] 22/tcp ALLOW IN Anywhere'],after=[...before,'[ 2] 443/tcp ALLOW IN Anywhere'];
try{
 const page=await browser.newPage({viewport:{width:1280,height:800}});let signed=false,role='admin',pending=false,confirmed=0,cancelled=0,applied=0,previews=0,interrupt=false,mode='native',labInventory='ready';
 await page.addInitScript(()=>{const active=new Set(),set=window.setInterval.bind(window),clear=window.clearInterval.bind(window);window.setInterval=(...args)=>{const id=set(...args);active.add(id);return id;};window.clearInterval=id=>{active.delete(id);clear(id);};window.wfActiveIntervals=()=>active.size;});
 await page.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname;const body=()=>route.request().postDataJSON();
  const reply=(status,json)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(json)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?authenticationFixture.instance:null});
  if(path.endsWith('/login')){signed=true;authenticationFixture=fixtureSession('fixture',role,mode);return reply(200,authenticationFixture);}
  if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(path.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
  if(path.endsWith('/firewall/rules'))return reply(200,ruleSnapshot([ruleRow(1,{port:22,protectedRule:true}),ruleRow(2,{port:8080})]));
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:pending?after:before,error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(role==='admin'?200:403,[]);
  if(path.endsWith('/packages/job'))return reply(role==='admin'&&mode!=='docker-lab'?200:403,{jobId:null,state:'none',changes:[],startedAtUtc:null,finishedAtUtc:null,error:null});
  if(path.endsWith('/services/inventory')&&mode==='docker-lab'){
   if(labInventory==='unavailable')return reply(503,{error:'Docker lab service inventory unavailable.'});
   return reply(200,{readOnly:true,mode:'docker-lab',units:labInventory==='empty'?[]:[{unit:'docker-fixture.service',load:'loaded',active:'active',sub:'running',boot:'enabled',actions:[]},...Array.from({length:80},(_,i)=>({unit:'lab-fixture-'+i+'.service',load:'loaded',active:'active',sub:'running',boot:'enabled',actions:[]}))],catalog:labInventory==='empty'?[]:[{package:'nginx',unit:'nginx.service',installed:'(none)',candidate:'unknown (local APT cache)',job:[]}]});
  }
  if(path.endsWith('/services/inventory'))return reply(role==='admin'?200:403,{units:Array.from({length:80},(_,i)=>({unit:`fixture${i}.service`,load:'loaded',active:'active',sub:'running',boot:'enabled',actions:[]})).concat([{unit:'nginx.service',load:'loaded',active:'active',sub:'running',boot:'enabled',actions:['start','stop','restart','enable','disable']}]),catalog:[{package:'nginx',unit:'nginx.service',installed:'1.0',candidate:'1.0',job:['inactive','success']}]});
  if(path.endsWith('/services/logs'))return reply(role==='admin'?200:403,{entries:Array.from({length:50},(_,i)=>({timestamp:'123',message:`Fixture journal entry ${i}`}))});
  if(path.endsWith('/services/action')){assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-token');assert.equal(body().acknowledged,true);return reply(role==='admin'?200:403,{accepted:true});}
  if(path.includes('/changes/')){
   if(role!=='admin')return reply(403,{});
   const state=()=>pending?{pending:true,changeId:id,actor:'fixture',deadlineUtc:Date.now()/1000+90,before,after}:{pending:false};
   if(path.endsWith('/pending'))return reply(200,state());
   if(path.endsWith('/history'))return reply(200,{events:Array.from({length:100},(_,i)=>({whenUtc:'2026-01-01T00:00:00Z',event:'confirmed',actor:'fixture',changeId:i.toString(16).padStart(48,'0')}))});
   assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-token');
   if(path.endsWith('/preview')){previews++;return reply(200,{changeId:id,operation:body().operation,before:null,after:body().rule,...(body().operation==='delete'?{selectedRule:ruleRow(2,{port:8080}).rule,logicalPosition:2,desiredTransition:{before:'active',after:'absent'}}:{}),expiresIn:120,rollbackSeconds:90,protectedPorts:[22,5443],warning:'Verify reachability'});}
   assert.equal(body().changeId,id);
   if(path.endsWith('/apply')){applied++;pending=true;if(interrupt){interrupt=false;return reply(503,{error:'Response interrupted'});}return reply(200,state());}
   if(path.endsWith('/confirm')){confirmed++;pending=false;return reply(200,state());}
   if(path.endsWith('/rollback')){cancelled++;pending=false;return reply(200,state());}
  } return reply(404,{});
 });
 await page.goto('http://127.0.0.1:'+server.address().port);
 async function login(){await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('test-only');await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();}
 const nav=(name)=>page.getByRole('button',{name,exact:true}).click();
 async function openFirewall(){await nav('Firewall');await page.getByRole('button',{name:'Add rule'}).waitFor();}
 async function begin(){await page.getByRole('button',{name:'Add rule'}).click();await page.getByRole('button',{name:'Preview change'}).click();const apply=page.getByRole('button',{name:'Apply with rollback'});await apply.waitFor();assert.equal(await apply.isEnabled(),false);await page.getByLabel(/understand the risks/).check();await apply.click();await page.getByText(/Confirmation pending/).waitFor();}
 async function finish(keep){if(keep){const confirm=page.getByRole('button',{name:'Confirm change'});assert.equal(await confirm.isEnabled(),false);await page.getByLabel(/verified external connectivity/).check();await confirm.click();}else await page.getByRole('button',{name:'Roll back now'}).click();await page.getByRole('button',{name:'Add rule'}).waitFor();}
 await login();await openFirewall();await begin();await finish(true);await begin();await finish(false);
 interrupt=true;await begin();await page.getByText('Response interrupted',{exact:true}).waitFor();await finish(false);
 assert.equal(applied,3);assert.equal(confirmed,1);assert.equal(cancelled,2);
 await page.getByRole('button',{name:'Delete rule 2'}).click();await page.getByRole('button',{name:'Preview change'}).click();await page.getByRole('button',{name:'Delete with rollback'}).waitFor();await page.getByRole('button',{name:'Cancel editing'}).click();await page.getByRole('button',{name:'Delete with rollback'}).waitFor({state:'hidden'});assert.equal(await page.getByRole('button',{name:'Delete with rollback'}).count(),0);
 await nav('Services');await page.getByRole('row').filter({hasText:'nginx.service'}).waitFor();
 await page.getByRole('button',{name:'stop',exact:true}).click();const serviceApply=page.getByRole('button',{name:'Apply service operation'});assert.equal(await serviceApply.isEnabled(),false);await page.getByLabel('I understand and approve this operation.').check();await serviceApply.click();await page.getByText('Operation accepted. Verify resulting service or package state.').waitFor();
 await nav('Overview');await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 const cdp=await page.context().newCDPSession(page);await cdp.send('Performance.enable');
 const samples=[],durations=[];async function sample(wave){await cdp.send('HeapProfiler.collectGarbage');await cdp.send('HeapProfiler.collectGarbage');const {metrics}=await cdp.send('Performance.getMetrics');const m=Object.fromEntries(metrics.map(x=>[x.name,x.value]));const d=await cdp.send('Memory.getDOMCounters');return {wave,heapBytes:m.JSHeapUsedSize,documents:d.documents,nodes:d.nodes,jsEventListeners:d.jsEventListeners,intervals:await page.evaluate(()=>window.wfActiveIntervals())};}
 // Repeated component construction/destruction and complete preview/confirm/cancel workflows on production Angular build.
 for(let wave=0;wave<7;wave++){
  for(let i=0;i<30;i++){
   const start=performance.now();await openFirewall();
   if(i%3===0){await begin();await finish(i%2===0);}
   if(i%3===0){await nav('Services');await page.getByRole('row').filter({hasText:'nginx.service'}).waitFor();await page.getByRole('button',{name:/^Logs:/}).click();await page.getByText('Fixture journal entry 49',{exact:true}).waitFor();await page.getByRole('dialog').getByRole('button',{name:'Close',exact:true}).click();}
   await nav('Local users');await page.getByRole('heading',{name:'Local users',exact:true}).waitFor();
   if(i%3===0){await nav('Activity');await page.getByRole('heading',{name:'Persistent firewall audit'}).waitFor();await page.getByRole('row').filter({hasText:'confirmed'}).last().waitFor();assert.equal(await page.getByRole('row').filter({hasText:'confirmed'}).count(),100);}
   await nav('Overview');await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
   if(wave>0)durations.push(performance.now()-start);
  }
  await page.waitForTimeout(100);samples.push(await sample(wave));
 }
 const sorted=durations.slice().sort((a,b)=>a-b);const report={description:'Production Angular in Chromium, authenticated API contract fixtures, two forced GC per sample, 30 lifecycle cycles/wave, 10 Safe Apply workflows, 10 full 100-event audit views and 10 service/journal views/wave; warmup wave excluded',samples,measuredCycles:durations.length,previewCount:previews,applied,confirmed,cancelled,p95Ms:sorted[Math.ceil(sorted.length*.95)-1]};
 await writeFile('safe-apply-browser-report.json',JSON.stringify(report,null,2));console.log(JSON.stringify(report,null,2));
 const baseline=samples[1];const last=samples.at(-1);
 assert.ok(last.heapBytes-baseline.heapBytes < 2*1024*1024,'Retained JS heap growth exceeded 2 MiB');
 assert.ok(last.heapBytes < 12*1024*1024,'Absolute retained JS heap exceeds 12 MiB');
 assert.ok(last.nodes-baseline.nodes < 40,'DOM node retention exceeded 40');
 assert.ok(last.documents-baseline.documents <= 1,'Detached document retention');
 assert.ok(last.jsEventListeners-baseline.jsEventListeners<20,'Listener retention exceeded 20');
 assert.ok(samples.every(x=>x.intervals===samples[0].intervals),'Component interval leaked on destruction');
 assert.ok(report.p95Ms<1500,'UI navigation/workflow p95 exceeded 1.5s');
 await page.getByRole('button',{name:'Sign out'}).click();role='viewer';await login();await nav('Firewall');await page.getByText('Raw UFW diagnostic (read-only)').click();await page.getByText(before[0],{exact:true}).waitFor();assert.equal(await page.getByRole('heading',{name:'Firewall Safe Apply'}).count(),0);assert.equal(await page.getByRole('button',{name:'Preview change'}).count(),0);assert.equal(await page.getByRole('button',{name:'Activity',exact:true}).count(),0);assert.equal(await page.getByRole('button',{name:'Services',exact:true}).count(),0);
 await page.getByRole('button',{name:'Sign out'}).click();role='admin';mode='docker-lab';await login();
 await page.getByText('Docker lab · read-only',{exact:true}).waitFor();await nav('Services');await page.getByRole('row').filter({hasText:'docker-fixture.service'}).waitFor();
 // Combined candidate: long real-data contract fixture scrolls inside the fixed lab shell.
 const labGeometry=()=>page.evaluate(()=>{
  const main=document.querySelector('main.content');
  const box=sel=>{const r=document.querySelector(sel).getBoundingClientRect();return [r.x,r.y,r.width,r.height];};
  return {header:box('.topbar'),nav:box('.sidebar'),main:box('main.content'),scroll:main.scrollTop,documentScroll:window.scrollY,contentHeight:main.scrollHeight,viewport:main.clientHeight};
 });
 const labInitial=await labGeometry();assert.ok(labInitial.contentHeight>labInitial.viewport+300);
 await page.mouse.move(labInitial.main[0]+labInitial.main[2]/2,labInitial.main[1]+labInitial.main[3]/2);await page.mouse.wheel(0,600);
 await page.waitForFunction(()=>document.querySelector('main.content').scrollTop>350);
 const labScrolled=await labGeometry();assert.deepEqual(labScrolled.header,labInitial.header);assert.deepEqual(labScrolled.nav,labInitial.nav);assert.equal(labScrolled.documentScroll,0);

 assert.equal(await page.getByRole('button',{name:'Install',exact:true}).count(),0);assert.equal(await page.getByRole('button',{name:/^Logs:/}).count(),0);
 await page.getByLabel('Filter services').fill('does-not-exist');await page.getByText('No services match the filter.',{exact:true}).waitFor();
 labInventory='unavailable';await page.getByRole('button',{name:'Refresh services'}).click();await page.getByText('Docker lab service inventory unavailable.',{exact:true}).waitFor();
 assert.equal(await page.getByRole('table').count(),0);await page.getByText('No service information is available. Refresh to retry.',{exact:true}).waitFor();
 labInventory='empty';await page.getByRole('button',{name:'Refresh services'}).click();await page.getByText('No service units reported by the local manager.',{exact:true}).waitFor();
 labInventory='ready';await nav('Firewall');await page.getByText('Firewall Safe Apply is unavailable in this read-only environment.',{exact:true}).waitFor();assert.equal(await page.getByRole('button',{name:'Preview change'}).count(),0);
 await nav('Activity');await page.getByText('Persistent firewall audit unavailable in this read-only environment.',{exact:true}).waitFor();
 console.log('PASS Docker read-only badge, real-data contract, filter, empty/unavailable states and hidden mutation/journal controls');
 await page.close();console.log('PASS production-browser Safe Apply behavior, role boundary, lifecycle memory and latency');
} finally{await browser.close();await new Promise(r=>server.close(r));}
