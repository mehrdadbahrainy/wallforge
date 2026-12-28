import {installLoginObserver,readCurrentLease,matchesLease} from './native-a1-login-observer.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {ruleSnapshot,ruleRow} from './firewall-fixture.mjs';
const fixture=JSON.parse(await readFile('application-profile-fixture.json','utf8'));
const detailsFixture=JSON.parse(await readFile('status-details-fixture.json','utf8'));
let detailsReads=0,holdDetails=false,releaseDetails;
const root=resolve('dist/wallforge/browser'),types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{try{
 const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+sep))throw Error('outside');
 const f=p===root?resolve(root,'index.html'):p,b=await readFile(f);res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(b);
}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:850}}),errors=[];page.on('pageerror',e=>errors.push(e.message));await page.addInitScript(installLoginObserver);
 let auth=false,role='admin',mode='native',session,kind='qualified',calls=[],mutations=[],releaseRead,releasePending,releaseRules,loginKind='valid',loginRequests=0,staleMe=false,delayPending=true,delayRules=true,pendingState={pending:false},ruleReads=0;
 await page.route('**/api/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname,method=req.method();
  const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:auth?'bound':'anonymous',instance:auth?session.instance:null});
  if(path.endsWith('/login')){loginRequests++;if(loginKind==='transport')return route.abort('failed');if(loginKind==='malformed')return route.fulfill({status:200,contentType:'application/json',body:'{'});if(loginKind==='invalidLease')return reply(200,{role:'admin',userName:'fixture',instance:'invalid'});auth=true;session=fixtureSession('fixture',role,mode);return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}
  if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,staleMe?{...refreshFixtureClock(session),instance:'F'.repeat(32)}:refreshFixtureClock(session));
  if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/status-details')){assert.equal(method,'GET');assert.equal(url.search,'');assert.equal(req.postData(),null);detailsReads++;if(holdDetails)await new Promise(r=>releaseDetails=r);return reply(200,detailsFixture.active);}
  if(path.endsWith('/firewall/application-profiles')){
   assert.equal(role,'admin');assert.ok(['native','docker-writable-lab'].includes(mode));assert.equal(method,'GET');assert.equal(url.search,'');assert.equal(req.postData(),null);calls.push({kind,path,method});
   if(kind==='busy')return reply(409,{error:'Another firewall request is in progress.'});
   if(kind==='failure')return reply(503,{error:'Untrusted source secret diagnostic detail'});
   if(kind==='oversize')return route.fulfill({status:200,contentType:'application/json',body:' '.repeat(400001)});
   if(kind==='malformed')return reply(200,{...fixture.qualified,manageable:true});
   if(kind==='contradictoryNss')return reply(200,{...fixture.dbNss,serviceSourceSha256:'a'.repeat(64)});
   if(kind==='contradictoryService')return reply(200,{...fixture.serviceUnavailable,serviceSourceSha256:'a'.repeat(64)});
   if(kind==='contradictoryProtection')return reply(200,{...fixture.protectionUnavailable,protectedPorts:[22,5443]});
   if(kind==='dockerFalse'){const d=fixture.dockerQualified;return reply(200,{...d,protectedPorts:[22,5443],items:d.items.map(r=>r.name==='WF Docker Management'?{...r,reasons:[],available:true}:r)});}

   if(kind==='delayed'){await new Promise(r=>releaseRead=r);try{return await reply(200,mode==='docker-writable-lab'?fixture.dockerQualified:fixture.qualified);}catch{return;}}
   return reply(200,fixture[kind]);
  }
  if(path.endsWith('/firewall/rules')){ruleReads++;if(delayRules)await new Promise(r=>releaseRules=r);return reply(200,ruleSnapshot([ruleRow(1,{port:22,protectedRule:true})]));}
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:['[ 1] 22/tcp ALLOW IN Anywhere'],error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/pending')){if(delayPending)await new Promise(r=>releasePending=r);return reply(200,pendingState);}
  if(method!=='GET'){mutations.push(path);return reply(400,{error:'Unexpected mutation'});}
  return reply(404,{});
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const panel=page.locator('.profile-catalogue'),region=page.getByRole('region',{name:'Installed application profiles, scroll horizontally if needed'});
 const row=name=>region.getByRole('row').filter({has:page.getByRole('rowheader').filter({hasText:name})});
 const search=page.getByLabel('Filter application profiles',{exact:true});
 const login=async()=>{await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await button('Firewall').click();};
 const browse=async()=>{await button('Browse installed profiles').click();await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();};
 const refresh=async(value)=>{kind=value;await button('Refresh installed profiles').click();};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await panel.waitFor();assert.equal(calls.length,0);
 await page.waitForFunction(()=>window.__wfA1LoginObserve.settled(0));const initialLease=await page.evaluate(()=>window.__wfA1LoginObserve.read(0));assert.ok(matchesLease(initialLease,'fixture','admin','native'));assert.equal(await page.evaluate(()=>window.__wfA1LoginObserve.count()),1);const initialMe=await page.evaluate(readCurrentLease);assert.ok(matchesLease(initialMe,'fixture','admin','native',initialLease.data.instance));
 const blocked=async()=>{await page.waitForFunction(()=>document.querySelector('.profile-catalogue button')?.disabled===true);assert.equal(calls.length,0);assert.equal(await button('Browse installed profiles').isDisabled(),true);};
 await blocked();assert.ok(releasePending);delayPending=false;releasePending();
 await page.waitForFunction(()=>document.querySelector('.profile-catalogue button')?.disabled===true);await new Promise((resolve,reject)=>{let n=0;const timer=setInterval(()=>{if(releaseRules||++n>100){clearInterval(timer);releaseRules?resolve():reject(Error('rules not requested'));}},20);});
 await blocked();delayRules=false;releaseRules();
 await page.getByRole('link',{name:'Application profiles',exact:true}).click();
 await browse();assert.equal(calls.length,1);await panel.getByText('42 of 42 installed profile definitions · Page 1 of 3').waitFor();
 assert.equal(await region.locator('tbody tr').count(),20);await button('Next profiles').click();await panel.getByText(/Page 2 of 3/).waitFor();assert.equal(calls.length,1);
 await search.fill('WF Safe');await panel.getByText(/1 of 42 installed profile definitions/).waitFor();assert.equal(await region.locator('tbody tr').count(),1);
 await row('WF Safe').getByText('TCP 18080',{exact:true}).waitFor();await row('WF Safe').getByText('UDP 18082:18084',{exact:true}).waitFor();
 await row('WF Safe').getByText('IP family unspecified · active rules not inspected').waitFor();await row('WF Safe').getByText('Verified definition',{exact:true}).waitFor();
 await row('WF Safe').getByText('Exact source digests',{exact:true}).click();await row('WF Safe').getByText(fixture.qualified.items.find(r=>r.name==='WF Safe').sourceSha256,{exact:true}).waitFor();assert.equal(calls.length,1);
 await search.fill('WF Duplicate');await panel.getByText(/2 of 42 installed profile definitions/).waitFor();assert.equal(await region.locator('tbody tr').count(),2);assert.equal(await region.getByText('Duplicate installed profile name',{exact:true}).count(),2);
 await search.fill('WF Protected');await region.getByText('Contains SSH/management port',{exact:true}).waitFor();await region.getByText('Unavailable',{exact:true}).waitFor();
 await search.fill('WF Named');await region.getByText('Named service or opaque port selector',{exact:true}).waitFor();await region.getByText('No complete bounded numeric expansion',{exact:true}).waitFor();
 await search.fill('WF Inherited');await region.getByText('Inherited DEFAULT fields',{exact:true}).waitFor();
 await search.fill('WF Implicit');await region.getByText('TCP 18090',{exact:false}).waitFor();await region.getByText('UDP 18090',{exact:false}).waitFor();await region.getByText('Implicit protocol (TCP and UDP)',{exact:true}).waitFor();
 await search.fill('WF Unicode');await region.getByText('سرویس آزمایشی',{exact:true}).waitFor();await region.getByText('Plain text <img src=x onerror=alert(1)>',{exact:true}).waitFor();assert.equal(await region.locator('img[src=x]').count(),0);
 await button('Clear profile filters').click();await page.getByLabel('Profile verification').selectOption('unavailable');await page.waitForFunction(()=>![...document.querySelectorAll('.profile-table .state-pill')].some(x=>x.textContent.trim()==='Verified definition'));assert.equal(await region.getByText('Verified definition',{exact:true}).count(),0);assert.equal(calls.length,1);
 for(const width of [390,320]){await page.setViewportSize({width,height:700});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));assert.ok(await region.evaluate(e=>e.clientWidth<=innerWidth&&e.scrollWidth>e.clientWidth));}
 await page.setViewportSize({width:1440,height:850});await button('Clear profile filters').click();
 await refresh('dbNss');await panel.getByText('Catalogue unavailable for verification',{exact:true}).waitFor();await panel.getByText(/only services: files is supported/).waitFor();assert.equal(await region.getByText('Verified definition',{exact:true}).count(),0);
 await refresh('untrusted');await panel.getByText('Untrusted or unreadable source file',{exact:true}).waitFor();assert.equal(await region.getByText('Verified definition',{exact:true}).count(),0);
 await refresh('serviceUnavailable');await panel.getByText('Trusted local service-name source unavailable',{exact:true}).waitFor();
 await refresh('protectionUnavailable');await panel.getByText('SSH/management port protection could not be verified',{exact:true}).first().waitFor();
 await refresh('changed');await panel.getByText('Catalogue unavailable or changed during read',{exact:true}).waitFor();assert.equal(await region.count(),0);
 await refresh('versionMismatch');await panel.getByText('Installed UFW version is not qualified',{exact:true}).waitFor();assert.equal(await region.count(),0);
 await refresh('empty');await panel.getByText('No installed profiles reported by the verified catalogue.',{exact:true}).waitFor();
 for(const bad of ['malformed','oversize','contradictoryNss','contradictoryService','contradictoryProtection','failure']){await refresh(bad);await panel.getByRole('alert').waitFor();assert.equal(await region.count(),0);assert.equal(await panel.getByText('Untrusted source secret diagnostic detail',{exact:true}).count(),0);}
 await refresh('busy');await panel.getByRole('alert').getByText('Another firewall request is in progress. Browse again when it finishes.').waitFor();
 kind='delayed';const before=calls.length,started=page.waitForRequest(r=>r.url().endsWith('/firewall/application-profiles'));await button('Refresh installed profiles').click();await started;await panel.getByText('Reading trusted local application profile definitions…',{exact:true}).waitFor();await button('Overview').click();await panel.waitFor({state:'hidden'});if(releaseRead)releaseRead();await button('Firewall').click();await panel.waitFor();assert.equal(calls.length,before+1);assert.equal(await region.count(),0);assert.equal(await button('Browse installed profiles').count(),1);
 kind='qualified';await browse();await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();
 await button('Overview').click();await panel.waitFor({state:'hidden'});const priorCalls=calls.length,priorRows=ruleReads;
 pendingState={pending:true,operation:'disable',actor:'fixture',changeId:'a'.repeat(48),deadlineUtc:Date.now()/1000+90,protectedPorts:[22,5443],before:['active'],after:['inactive']};delayPending=true;releasePending=undefined;await button('Firewall').click();await panel.waitFor();await page.waitForFunction(()=>document.querySelector('.profile-catalogue button')?.disabled===true);assert.equal(calls.length,priorCalls);assert.equal(ruleReads,priorRows);assert.ok(releasePending);delayPending=false;releasePending();await page.getByText(/Confirmation pending/).waitFor();await button('Close review').click();assert.equal(await page.locator('wf-firewall-rules-table').count(),0);const journal=JSON.stringify(pendingState);kind='delayed';releaseRead=undefined;await button('Browse installed profiles').click();await panel.getByText('Reading trusted local application profile definitions…',{exact:true}).waitFor();assert.equal(calls.length,priorCalls+1);assert.equal(ruleReads,priorRows);await button('Review pending change').click();assert.equal(await button('Roll back now').isEnabled(),true);assert.deepEqual(mutations,[]);await button('Close review').click();assert.ok(releaseRead);releaseRead();await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();assert.equal(JSON.stringify(pendingState),journal);assert.equal(calls.length,priorCalls+1);assert.equal(ruleReads,priorRows);pendingState={pending:false};
 const beforeRole=calls.length;await button('Sign out').click();role='viewer';await login();await page.getByRole('heading',{name:/UFW rules/}).waitFor();assert.equal(await panel.count(),0);assert.equal(await page.getByRole('link',{name:'Application profiles',exact:true}).count(),0);assert.equal(calls.length,beforeRole);
 await button('Sign out').click();role='admin';mode='docker-lab';await login();await page.getByRole('heading',{name:/UFW rules/}).waitFor();assert.equal(await panel.count(),0);assert.equal(calls.length,beforeRole);
 await button('Sign out').click();mode='docker-writable-lab';kind='qualified';await login();await panel.waitFor();assert.equal(calls.length,beforeRole);
 kind='qualified';await button('Browse installed profiles').click();await panel.getByRole('alert').waitFor();assert.equal(await region.count(),0);
 await refresh('dockerFalse');await panel.getByRole('alert').waitFor();assert.equal(await region.count(),0);
 await refresh('dockerQualified');await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();await search.fill('WF Docker Management');await region.getByText('Contains SSH/management port',{exact:true}).waitFor();await region.getByText('Unavailable',{exact:true}).waitFor();assert.equal(calls.length,beforeRole+3);
 // Two explicit sibling reads, both directions, no overlap or replay.
 const detailsPanel=page.locator('.ufw-status-details'),detailsButton=()=>detailsPanel.getByRole('button',{name:/^(Read|Refresh) status details$/});
 const refreshProfiles=()=>button('Refresh installed profiles');
 const peerBlocked=async(control)=>{await control.waitFor();assert.equal(await control.isDisabled(),true);await control.evaluate(e=>e.dispatchEvent(new MouseEvent('click',{bubbles:true})));};
 let a1Before=calls.length,d1Before=detailsReads;holdDetails=true;releaseDetails=undefined;await detailsButton().click();await detailsPanel.getByText('Reading trusted UFW status details…',{exact:true}).waitFor();await peerBlocked(refreshProfiles());assert.equal(calls.length,a1Before);assert.equal(detailsReads,d1Before+1);assert.ok(releaseDetails);holdDetails=false;releaseDetails();await detailsPanel.getByText(/Snapshot received/).waitFor();kind='dockerQualified';await refreshProfiles().click();await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();assert.equal(calls.length,a1Before+1);assert.equal(detailsReads,d1Before+1);
 await detailsPanel.getByText('Refresh cooldown: please wait.').waitFor({state:'hidden',timeout:6000});a1Before=calls.length;d1Before=detailsReads;kind='delayed';releaseRead=undefined;await refreshProfiles().click();await panel.getByText('Reading trusted local application profile definitions…',{exact:true}).waitFor();await peerBlocked(detailsButton());assert.equal(detailsReads,d1Before);assert.equal(calls.length,a1Before+1);assert.ok(releaseRead);releaseRead();await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();await detailsButton().click();await detailsPanel.getByText(/Snapshot received/).waitFor();assert.equal(detailsReads,d1Before+1);assert.equal(calls.length,a1Before+1);
 assert.deepEqual(mutations,[]);assert.deepEqual(errors,[]);console.log('PASS sibling A1/D1 simultaneous demand guard, both directions, disabled event dispatch zero GET plus manual valid click');
 // Actual packaged Angular login observer: new document, one real user action
 // per case. The test only asserts sanitized settlement and no replay.
 await button('Sign out').click();auth=false;role='admin';mode='native';
 for(const [scenario,event,classification] of [['transport','fetch-rejection','fetch-rejected'],['malformed','eof','invalid-json'],['invalidLease','eof','invalid-lease']]){
  loginKind=scenario;await page.reload();await page.locator('#loginName').waitFor();const beforeLogins=loginRequests;await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await button('Sign in').click();await page.waitForFunction(()=>window.__wfA1LoginObserve.settled(0));const seen=await page.evaluate(()=>window.__wfA1LoginObserve.read(0));assert.equal(seen.event,event);assert.equal(seen.classification,classification);assert.equal(seen.data,null);assert.equal(matchesLease(seen,'fixture','admin','native'),false);assert.equal(await page.evaluate(()=>window.__wfA1LoginObserve.count()),1);assert.equal(loginRequests,beforeLogins+1);await page.locator('#loginName').waitFor();assert.equal(await page.getByRole('heading',{name:'Overview',exact:true}).count(),0);
 }
 loginKind='valid';await page.reload();await page.locator('#loginName').waitFor();const exactBefore=loginRequests;await login();await page.waitForFunction(()=>window.__wfA1LoginObserve.settled(0));const lease=await page.evaluate(()=>window.__wfA1LoginObserve.read(0));assert.ok(matchesLease(lease,'fixture','admin','native'));const current=await page.evaluate(readCurrentLease);assert.ok(matchesLease(current,'fixture','admin','native',lease.data.instance));staleMe=true;const stale=await page.evaluate(readCurrentLease);assert.equal(stale.event,'eof');assert.equal(stale.classification,'typed-lease');assert.equal(matchesLease(stale,'fixture','admin','native',lease.data.instance),false);staleMe=false;assert.equal(loginRequests,exactBefore+1);assert.equal(await page.evaluate(()=>window.__wfA1LoginObserve.count()),1);assert.deepEqual(mutations,[]);assert.deepEqual(errors,[]);console.log('PASS actual original Angular login EOF and bounded independent /me EOF, transport/malformed/invalid/stale identity refusal and exactly one login POST per manual action');

 console.log('PASS actual built Chromium A1 bounded read-only catalogue: exact backend rows, numeric expansions, family not inspected, duplicate/protection/opaque flags, unqualified and malformed views, local pagination/filter, XSS-safe text, role/mode and cancelled late reads; fixed no-query GET only, zero mutation.');
}finally{await browser.close();await new Promise(r=>server.close(r));}
