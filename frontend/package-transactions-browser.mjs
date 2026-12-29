import { fixtureSession, refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile,mkdir,writeFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
const root=resolve('dist/wallforge/browser'),output=resolve('package-transaction-evidence');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server=createServer(async(req,res)=>{try{const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+'/')){res.writeHead(403);res.end();return;}const file=p===root?resolve(root,'index.html'):p;res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});res.end(await readFile(file));}catch{res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
await mkdir(output,{recursive:true});
try{
 const page=await browser.newPage({viewport:{width:1440,height:900}});let signed=false,role='admin',mode='native',caseMode='normal',planRequests=[],confirmRequests=[],jobReads=0,unexpectedMutation=false;
 let stressReads=false,gateActive=0,maxGate=0,readCounts={inventory:0,job:0,upgradable:0},readBusy={inventory:0,job:0,upgradable:0};
 let job={jobId:null,state:'none',changes:[],startedAtUtc:null,finishedAtUtc:null,error:null};
 const units=Array.from({length:80},(_,i)=>({unit:'fixture-'+i+'.service',load:'loaded',active:'active',sub:'running',boot:'enabled',actions:[]}));
 const updates=[
 {name:'alpha',installedVersion:'1.0',candidateVersion:'2.0',eligible:true,blockedReason:null},
 {name:'held-tool',installedVersion:'1.0',candidateVersion:'1.1',eligible:false,blockedReason:'Package is held'},
 {name:'nginx',installedVersion:'1.0',candidateVersion:'1.2',eligible:true,blockedReason:null},
 {name:'vim',installedVersion:'9.0',candidateVersion:'9.1',eligible:true,blockedReason:null},
 {name:'critical-runtime',installedVersion:'1.0',candidateVersion:'2.0',eligible:false,blockedReason:'Protected system dependency'}
 ];
 const catalogue=[
 {name:'curl',description:'Download client',installedState:'not-installed',installedVersion:null,candidateState:'available',candidateVersion:'7.1',installationSupported:false,serviceEvidence:'unknown',units:[],unitsTruncated:false},
 {name:'ufw',description:'Firewall',installedState:'installed',installedVersion:'1.0',candidateState:'available',candidateVersion:'1.1',installationSupported:true,serviceEvidence:'installed-package-file-list',units:['ufw.service'],unitsTruncated:false},
 {name:'mystery',description:'Unknown metadata',installedState:'unknown',installedVersion:null,candidateState:'available',candidateVersion:'3.0',installationSupported:false,serviceEvidence:'unknown',units:[],unitsTruncated:false}
 ];
 const now='2026-12-27T12:00:00Z';let currentPlan=null,releaseSlowPlan=null;
 const change=(name,action,requested=true)=>({name,action,installedVersion:action==='install'?null:'1.0',candidateVersion:'2.0',origin:'Ubuntu noble-updates · verified source',requested});
 const resetJob=()=>{job={jobId:null,state:'none',changes:[],startedAtUtc:null,finishedAtUtc:null,error:null};};
 await page.route('**/api/**',async route=>{
  const url=new URL(route.request().url()),path=url.pathname,method=route.request().method(),body=()=>route.request().postDataJSON(),reply=(status,json)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(json)});
  const key=path.endsWith('/services/inventory')?'inventory':path.endsWith('/packages/job')?'job':path.endsWith('/packages/upgradable')?'upgradable':null;
  if(key){readCounts[key]++;gateActive++;maxGate=Math.max(maxGate,gateActive);}
  try{
  if(key&&stressReads)await new Promise(r=>setTimeout(r,80));
  if(key&&readBusy[key]>0){readBusy[key]--;return await reply(409,{error:'Another firewall request is in progress.'});}
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?authenticationFixture.instance:null});
  if(path.endsWith('/login')){signed=true;authenticationFixture=fixtureSession('fixture',role,mode);return reply(200,authenticationFixture);}
  if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(path.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/changes/pending'))return reply(200,{pending:false});
  if(path.endsWith('/services/inventory'))return await reply(200,{readOnly:mode==='docker-lab',units,catalog:[{package:'nginx',unit:'nginx.service',installed:'(none)',candidate:'1.2',metadataState:'ready',job:['inactive','success']}]});
  if(path.endsWith('/services/packages'))return reply(200,{query:'',limit:20,items:catalogue,nextCursor:null,cacheVersion:'a'.repeat(64),indexCount:2,oldestIndexUtc:now,newestIndexUtc:now,observedAtUtc:now,readOnly:true});
  if(path.endsWith('/packages/upgradable')){
   const q=url.searchParams.get('q')??'',offset=Number(url.searchParams.get('offset')??0);
   if(caseMode==='list-unavailable')return await reply(503,{error:'Local installed package metadata unavailable'});
   if(caseMode==='list-unknown-conflict')return await reply(409,{error:'Different conflict; do not retry'});
   assert.equal(method,'GET');assert.equal(url.searchParams.get('limit'),'20');
   const all=updates.filter(x=>x.name.includes(q));const pageRows=all.slice(offset,offset+3);
   return await reply(200,{items:pageRows,observedAtUtc:now,readOnly:mode==='docker-lab',total:all.length,nextOffset:offset+3<all.length?offset+3:null});
  }
  if(path.endsWith('/packages/job')){jobReads++;assert.equal(method,'GET');return await (mode==='docker-lab'||role!=='admin'?reply(403,{}):reply(200,job));}
  if(path.endsWith('/packages/plan')){
   assert.equal(method,'POST');assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-token');
   assert.equal(role,'admin');assert.notEqual(mode,'docker-lab');const req=body();planRequests.push(req);
   const blocked=caseMode==='blocked'||caseMode==='no-op'||(req.selection==='all'&&caseMode!=='all-safe'),names=caseMode==='no-op'?[]:req.selection==='all'?updates.filter(x=>x.eligible).map(x=>x.name):req.packages;
   currentPlan={operation:req.operation,planId:blocked?null:'plan-'+planRequests.length,expiresAtUtc:blocked?null:new Date(Date.now()+(caseMode==='expired'?500:120000)).toISOString(),requested:names,changes:blocked?[]:[...names.map(n=>change(n,req.operation)),change('dependency-lib','install',false)],blocked:caseMode==='no-op'?[]:blocked?[{name:'critical-runtime',reason:'Protected dependency would be affected'}]:caseMode==='all-safe'?[{name:'held-tool',reason:'Held package excluded'},{name:'critical-runtime',reason:'Protected package excluded'}]:[],downloadBytes:1048576,additionalDiskBytes:null,restartRisk:'APT maintainer scripts may restart services; check reachability.',warning:'Review exact request and dependency changes.',canConfirm:!blocked};
   if(caseMode==='malformed')currentPlan={...currentPlan,changes:[{...change('danger','upgrade'),action:'remove'}]};
   if(caseMode==='slow-plan'){const saved=currentPlan;await new Promise(r=>releaseSlowPlan=r);return reply(200,saved).catch(()=>{});}
   return reply(200,currentPlan);
  }
  if(path.endsWith('/packages/confirm')){
   assert.equal(method,'POST');assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-token');const req=body();confirmRequests.push(req);
   assert.deepEqual(req,{planId:currentPlan.planId});
   if(caseMode==='conflict')return reply(409,{error:'Plan changed. Create a fresh preview.'});
   job={jobId:'job-'+confirmRequests.length,state:'running',changes:currentPlan.changes,startedAtUtc:now,finishedAtUtc:null,error:null};return reply(200,{jobId:job.jobId,state:job.state});
  }
  if(method!=='GET')unexpectedMutation=true;
  return reply(404,{});
  }finally{if(key)gateActive--;}
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const section=page.locator('section.package-transactions'),updatesTable=page.getByRole('region',{name:'Installed package updates table'}),planTable=page.getByRole('region',{name:'APT transaction plan'});
 async function login(){await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('test-only');await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();}
 async function services(){await button('Services').click();await page.getByRole('heading',{name:'Installed package updates'}).waitFor();}
 async function readyJob(){await section.getByText('No reported operation.',{exact:true}).waitFor();}
 async function showList(){await button('Check available updates').click();await updatesTable.waitFor();}
 async function selected(name){await updatesTable.getByRole('checkbox',{name:'Select '+name,exact:true}).check();}
 async function planReady(){await page.getByRole('heading',{name:/Review .* plan/}).waitFor();await planTable.waitFor();}
 async function acknowledge(){await section.getByLabel(/I reviewed all requested/).check();}
 async function shot(name){await page.screenshot({path:resolve(output,name+'.png'),animations:'disabled'});}
 await page.goto('http://127.0.0.1:'+server.address().port);await login();stressReads=true;readBusy.inventory=1;readBusy.job=1;await services();await readyJob();assert.equal(readCounts.inventory,2);assert.equal(readCounts.job,2);assert.equal(maxGate,1,'Initial inventory + package job must serialize');stressReads=false;
 await page.getByRole('link',{name:'Package updates',exact:true}).first().focus();await page.getByRole('link',{name:'Package updates',exact:true}).first().press('Enter');
 await page.waitForFunction(()=>document.activeElement?.id==='package-updates'&&scrollY===0);
 await showList();await updatesTable.getByRole('cell',{name:'held-tool',exact:true}).waitFor();assert.equal(await updatesTable.getByRole('checkbox',{name:'Select held-tool'}).isEnabled(),false);
 await button('Select eligible on this page').click();await section.getByText('2 selected across pages (maximum 100)',{exact:true}).waitFor();
 await button('Next updates').click();await updatesTable.getByRole('cell',{name:'vim',exact:true}).waitFor();await selected('vim');await section.getByText('3 selected across pages (maximum 100)',{exact:true}).waitFor();
 await shot('01-installed-updates');
 await button('Preview selected updates (3)').click();await planReady();assert.deepEqual(planRequests.at(-1),{operation:'upgrade',selection:'selected',packages:['alpha','nginx','vim']});
 assert.equal(confirmRequests.length,0);assert.equal(await button('Confirm package changes').isEnabled(),false);assert.equal(await button('Clear selection').isEnabled(),false);await planTable.getByRole('cell',{name:'dependency-lib',exact:true}).waitFor();
 await section.getByText('Unknown',{exact:true}).waitFor();await shot('02-upgrade-plan');await acknowledge();await button('Confirm package changes').click();await section.getByText('running',{exact:true}).waitFor();assert.equal(confirmRequests.length,1);
 await button('Overview').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();const stoppedReads=jobReads;await page.waitForTimeout(2200);assert.equal(jobReads,stoppedReads,'Job polling must stop when leaving the package view');await services();await section.getByText('running',{exact:true}).waitFor();await shot('03-running-job-resumed');
 job={...job,state:'failed',finishedAtUtc:now,error:'Package script failed; inspect dpkg',changes:job.changes.map((c,i)=>({...c,observedVersion:i===0?c.candidateVersion:null,verification:i===0?'matched':'unverified'}))};await button('Refresh job status').click();await section.getByText(/Job did not complete successfully/).waitFor();await section.getByText(/Observed: 2.0 · Verified match/).first().waitFor();await section.getByText(/Observed: Unknown · Unverified/).first().waitFor();await shot('04-failed-job-observed');
 await showList();await page.getByLabel('Search installed updates').fill('held');await button('Search updates').click();await section.getByText(/1 on this page · 1 updates matching search/).waitFor();await updatesTable.getByText('held-tool',{exact:true}).waitFor();assert.equal(await updatesTable.getByRole('row').count(),2);
 caseMode='blocked';await button('Preview all eligible updates').click();await section.getByText('Blocked packages / conditions',{exact:true}).waitFor();assert.deepEqual(planRequests.at(-1),{operation:'upgrade',selection:'all',packages:[]});assert.equal(await button('Confirm package changes').count(),0);await shot('05-blocked-all');await button('Close preview').click();caseMode='no-op';await button('Preview all eligible updates').click();await section.getByText('No eligible package changes were found for this request.',{exact:true}).waitFor();assert.equal(await button('Confirm package changes').count(),0);await button('Close preview').click();
 caseMode='all-safe';await button('Preview all eligible updates').click();await planReady();await section.getByText(/These exclusions will not be changed by this plan/).waitFor();await planTable.getByRole('cell',{name:'alpha',exact:true}).waitFor();assert.equal(await planTable.getByRole('cell',{name:'held-tool',exact:true}).count(),0);await acknowledge();await button('Confirm package changes').click();await section.getByText('running',{exact:true}).waitFor();job={...job,state:'succeeded',finishedAtUtc:now};const beforeTerminalReads=readCounts.upgradable;const beforeTerminalMutations=confirmRequests.length;stressReads=true;readBusy.upgradable=2;await button('Refresh job status').click();await section.getByText(/Package job reports success/).waitFor();await updatesTable.waitFor();assert.equal(readCounts.upgradable-beforeTerminalReads,3);assert.equal(confirmRequests.length,beforeTerminalMutations,'No mutation retry during automatic list contention');assert.equal(maxGate,1,'Post-transaction inventory and updates must serialize');stressReads=false;
 await page.getByLabel('Search installed updates').fill('alpha');await button('Search updates').click();await updatesTable.getByText('alpha',{exact:true}).waitFor();
 await selected('alpha');const beforeExhaust=readCounts.upgradable;readBusy.upgradable=3;await section.getByRole('button',{name:'Refresh local results',exact:true}).click();await section.getByText('Another firewall request is in progress.',{exact:true}).waitFor();assert.equal(readCounts.upgradable-beforeExhaust,3);assert.equal(await updatesTable.count(),0);assert.equal(await button('Confirm package changes').count(),0);await section.getByRole('button',{name:'Refresh local results',exact:true}).click();await updatesTable.waitFor();await section.getByText('1 selected across pages (maximum 100)',{exact:true}).waitFor();assert.equal(await updatesTable.getByRole('checkbox',{name:'Select alpha'}).isChecked(),true);
 const unknownBefore=readCounts.upgradable;caseMode='list-unknown-conflict';await section.getByRole('button',{name:'Refresh local results',exact:true}).click();await section.getByText('Different conflict; do not retry',{exact:true}).waitFor();assert.equal(readCounts.upgradable-unknownBefore,1);caseMode='normal';await section.getByRole('button',{name:'Refresh local results',exact:true}).click();await updatesTable.waitFor();await button('Clear selection').click();
 caseMode='expired';await updatesTable.getByRole('button',{name:'Preview update alpha',exact:true}).click();await planReady();await section.getByText('This plan has expired. Create a fresh preview.',{exact:true}).waitFor();assert.equal(await button('Confirm package changes').count(),0);await shot('06-expired');
 caseMode='malformed';await button('Create fresh preview').click();await section.getByText(/Invalid or incomplete package plan response/).waitFor();assert.equal(await button('Confirm package changes').count(),0);
 caseMode='conflict';await button('Create fresh preview').click();await planReady();await acknowledge();await button('Confirm package changes').click();await section.getByText('Plan changed. Create a fresh preview.',{exact:true}).waitFor();assert.equal(await button('Confirm package changes').count(),0);await shot('07-conflict');await button('Close preview').click();
 caseMode='normal';await page.getByRole('link',{name:'APT catalogue',exact:true}).click();await button('Browse packages').click();const catalogueTable=page.getByRole('region',{name:'APT package catalogue table'});await catalogueTable.waitFor();assert.equal(await catalogueTable.getByRole('button',{name:'Preview install mystery'}).count(),0);assert.equal(await catalogueTable.getByRole('button',{name:'Preview install ufw'}).count(),0);await shot('08-catalogue');
 const curlTrigger=catalogueTable.getByRole('button',{name:'Preview install curl',exact:true});
 caseMode='slow-plan';await curlTrigger.click();
 const loadingModal=page.getByRole('dialog',{name:'Review installation plan'});await loadingModal.getByText('Generating a read-only APT plan. No package changes are being made.').waitFor();
 while(!releaseSlowPlan)await new Promise(r=>setTimeout(r,10));
 const beforeLoadingCancel=confirmRequests.length;await page.keyboard.press('Escape');await loadingModal.waitFor({state:'hidden'});
 await page.waitForFunction(()=>document.activeElement?.getAttribute('aria-label')==='Preview install curl');
 caseMode='normal';releaseSlowPlan();await page.waitForTimeout(100);assert.equal(await loadingModal.isVisible(),false);assert.equal(confirmRequests.length,beforeLoadingCancel);
 await curlTrigger.scrollIntoViewIfNeeded();
 const beforeScroll=await page.locator('main.content').evaluate(e=>e.scrollTop);
 await curlTrigger.click();await planReady();assert.deepEqual(planRequests.at(-1),{operation:'install',selection:'selected',packages:['curl']});
 const modal=page.getByRole('dialog',{name:'Review installation plan'});
 assert.equal(await modal.isVisible(),true);assert.ok(await modal.evaluate(e=>e.matches(':modal')));
 await page.waitForFunction(()=>document.activeElement?.getAttribute('aria-label')==='Close package review'&&scrollY===0);
 assert.ok(Math.abs((await page.locator('main.content').evaluate(e=>e.scrollTop))-beforeScroll)<2,'Opening plan must not jump the background');
 assert.equal(await modal.getByText('curl',{exact:true}).first().isVisible(),true);
 await modal.getByRole('button',{name:'Discard preview'}).focus();await page.keyboard.press('Tab');assert.equal(await modal.getByRole('button',{name:'Close package review'}).evaluate(e=>e===document.activeElement),true);await page.keyboard.press('Shift+Tab');assert.equal(await modal.getByRole('button',{name:'Discard preview'}).evaluate(e=>e===document.activeElement),true);
 const beforeEscape=confirmRequests.length;await page.keyboard.press('Escape');await modal.waitFor({state:'hidden'});
 await page.waitForFunction(()=>document.activeElement?.getAttribute('aria-label')==='Preview install curl');
 assert.equal(confirmRequests.length,beforeEscape);
 await curlTrigger.click();await planReady();
 await page.setViewportSize({width:390,height:844});await page.getByRole('heading',{name:'Review installation plan'}).scrollIntoViewIfNeeded();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await shot('09-mobile-plan');
 await page.setViewportSize({width:320,height:700});await page.getByRole('heading',{name:'Review installation plan'}).scrollIntoViewIfNeeded();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await shot('10-small-mobile-plan');assert.ok(await modal.getByRole('button',{name:'Confirm package changes'}).evaluate(e=>{const r=e.getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight+1;}),'Confirm must remain visible on 320px mobile');
 await page.setViewportSize({width:1280,height:800});await acknowledge();await button('Confirm package changes').click();await section.getByText('running',{exact:true}).waitFor();job={...job,state:'succeeded',finishedAtUtc:now};await button('Refresh job status').click();await section.getByText(/Package job reports success/).waitFor();
 caseMode='list-unavailable';await button('Refresh local results').first().click();await section.getByText('Local installed package metadata unavailable',{exact:true}).waitFor();assert.equal(await updatesTable.count(),0);await shot('11-unavailable');
 // Cancel a retry on navigation; no read retries after leaving, and no mutation replay.
 caseMode='normal';readBusy.job=3;const beforeRetry=readCounts.job;const beforeCancelMutations=confirmRequests.length;const firstBusy=page.waitForResponse(r=>r.url().endsWith('/packages/job')&&r.status()===409);await button('Refresh job status').click();await firstBusy;await button('Overview').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.waitForTimeout(1200);assert.equal(readCounts.job-beforeRetry,1);assert.equal(confirmRequests.length,beforeCancelMutations);readBusy.job=0;
 // Actual browser preview/discard lifecycle regression with warmup and repeated component recreation.
 caseMode='normal';await services();await section.getByText(/Package job reports success/).waitFor();await button('Overview').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await services();await section.getByText(/Package job reports success/).waitFor();
 const cdp=await page.context().newCDPSession(page);await cdp.send('Performance.enable');const durations=[];
 async function sample(){await cdp.send('HeapProfiler.collectGarbage');await cdp.send('HeapProfiler.collectGarbage');const {metrics}=await cdp.send('Performance.getMetrics');return {heap:metrics.find(x=>x.name==='JSHeapUsedSize').value,...await cdp.send('Memory.getDOMCounters')};}
 let baseline,finish;
 for(let wave=0;wave<4;wave++){
  await page.getByRole('link',{name:'APT catalogue',exact:true}).click();if(await button('Browse packages').count())await button('Browse packages').click();
  await catalogueTable.getByRole('button',{name:'Preview install curl',exact:true}).waitFor();
  for(let i=0;i<10;i++){const start=performance.now();await catalogueTable.getByRole('button',{name:'Preview install curl',exact:true}).click();await planReady();await button('Discard preview').click();await button('Confirm package changes').waitFor({state:'detached'});if(wave>0)durations.push(performance.now()-start);}
  await button('Overview').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.waitForTimeout(100);
  if(wave===0)baseline=await sample();if(wave===3)finish=await sample();
  await services();await section.getByText(/Package job reports success/).waitFor();
 }
 assert.ok(finish.heap-baseline.heap<2*1024*1024,'Retained package-preview JS heap growth exceeded 2MiB');assert.ok(finish.nodes-baseline.nodes<40,'Retained DOM nodes grew by 40 or more');assert.ok(finish.documents-baseline.documents<=1,'Detached package-preview documents retained');
 const lifecycle={cycles:durations.length,baseline,finish,p95Ms:durations.sort((a,b)=>a-b)[Math.ceil(durations.length*.95)-1]};console.log('Package preview/discard lifecycle',JSON.stringify(lifecycle));
 assert.equal(confirmRequests.length,4,'Repeated preview/discard never confirms');
 await button('Sign out').click();role='admin';mode='docker-lab';caseMode='normal';resetJob();const beforeJobReads=jobReads;await login();await services();await showList();assert.equal(await updatesTable.getByRole('checkbox').count(),0);assert.equal(await button('Preview all eligible updates').count(),0);assert.equal(jobReads,beforeJobReads);await button('Browse packages').click();await catalogueTable.waitFor();assert.equal(await catalogueTable.getByRole('button',{name:/Preview install/}).count(),0);await shot('12-read-only');
 await button('Sign out').click();role='viewer';await login();assert.equal(await button('Services').count(),0);assert.equal(await page.getByRole('heading',{name:'Installed package updates'}).count(),0);
 assert.equal(unexpectedMutation,false);assert.equal(confirmRequests.length,4,'Only explicit approved confirmation requests sent (selected, eligible-all, conflict, install)');
 await writeFile(resolve(output,'report.json'),JSON.stringify({scope:'Actual Chromium with synthetic API contracts, no real package operation',plans:planRequests.length,confirmationRequests:confirmRequests.length,jobReads,scenes:12,lifecycle},null,2));
 console.log('PASS package transaction and bounded serialized read-only recovery, known contention/exhaustion/cancellation, selected/all/blocked, role/keyboard/mobile and no mutation replay');
 await page.close();
}finally{await browser.close();await new Promise(r=>server.close(r));}
