import {installDetailsObserver} from './native-status-details-observer.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {ruleSnapshot,ruleRow} from './firewall-fixture.mjs';
const fixture=JSON.parse(await readFile('status-details-fixture.json','utf8'));
const root=resolve('dist/wallforge/browser'),types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{try{
 const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+sep))throw Error('outside');
 const f=p===root?resolve(root,'index.html'):p,b=await readFile(f);res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(b);
}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:850}}),errors=[];page.on('pageerror',e=>errors.push(e.message));await page.addInitScript(installDetailsObserver);
 let auth=false,role='admin',mode='native',session,kind='active',calls=[],mutations=[],releaseRead,releasePending,releaseRules,delayPending=true,delayRules=true,pendingState={pending:false},ruleReads=0;
 await page.route('**/api/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname,method=req.method();
  const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:auth?'bound':'anonymous',instance:auth?session.instance:null});
  if(path.endsWith('/login')){auth=true;session=fixtureSession('fixture',role,mode);return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}
  if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));
  if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/status-details')){
   assert.equal(role,'admin');assert.ok(['native','docker-writable-lab'].includes(mode));assert.equal(method,'GET');assert.equal(url.search,'');assert.equal(req.postData(),null);calls.push({kind,path,method});
   if(kind==='failure')return reply(503,{error:'Untrusted source secret diagnostic detail'});
   if(kind==='oversize')return route.fulfill({status:200,contentType:'application/json',body:' '.repeat(2049)});
   if(kind==='malformed')return reply(200,{...fixture.active,manageable:true});
   if(kind==='contradictory')return reply(200,{...fixture.pending,agreement:'matches'});
   if(kind==='delayed'||kind==='delayedPending'){const response=kind==='delayedPending'?fixture.pending:fixture.active;await new Promise(r=>releaseRead=r);try{return await reply(200,response);}catch{return;}}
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
 const panel=page.locator('.ufw-status-details'),read=()=>panel.getByRole('button',{name:'Read status details',exact:true}),refresh=()=>panel.getByRole('button',{name:'Refresh status details',exact:true});
 const login=async()=>{await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await button('Firewall').click();};
 const ready=async()=>{await panel.getByText('Refresh cooldown: please wait.').waitFor({state:'hidden',timeout:6000});};
 const reread=async(value)=>{await ready();kind=value;await refresh().click();};
 const field=async(label,value)=>{await panel.locator('dl>div').filter({has:page.getByText(label,{exact:true})}).getByText(value,{exact:true}).waitFor();};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await panel.waitFor();assert.equal(calls.length,0);
 const blocked=async()=>{await page.waitForFunction(()=>document.querySelector('.ufw-status-details button')?.disabled===true);assert.equal(calls.length,0);assert.equal(await read().isDisabled(),true);};
 await blocked();assert.ok(releasePending);delayPending=false;releasePending();
 await new Promise((resolve,reject)=>{let n=0;const timer=setInterval(()=>{if(releaseRules||++n>100){clearInterval(timer);releaseRules?resolve():reject(Error('rules not requested'));}},20);});
 await blocked();delayRules=false;releaseRules();
 await page.getByRole('link',{name:'Status details',exact:true}).click();
 await read().click();await field('Configured enable','Enabled');await field('Observed managed status','Active');await field('Configured / observed agreement','Matches');
 await field('IPv6 support','Enabled');await field('Logging level','low');await field('Default incoming policy','deny');await field('Default outgoing policy','allow');await field('Default routed policy','deny');await field('Default application policy','skip');await field('Manage built-in chains','No');
 await panel.getByText(/Effective policy: not inspected/).waitFor();await panel.getByText(/Snapshot received/).waitFor();await panel.getByText(/Configured enable and logging: \/etc\/ufw\/ufw.conf/).waitFor();assert.equal(calls.length,1);
 const settlement=async(index,event,classification)=>{await page.waitForFunction(i=>window.__wfD1DetailsObserve.settled(i),index);const r=await page.evaluate(i=>window.__wfD1DetailsObserve.read(i),index);assert.equal(r.event,event);assert.equal(r.classification,classification);return r;};
 const observed=await settlement(0,'eof','body-json');assert.equal(observed.status,200);assert.deepEqual(observed.data,fixture.active);
 assert.equal(await refresh().isDisabled(),true);await button('Refresh rules').click();await panel.getByText(/Snapshot stale/).waitFor();assert.equal(calls.length,1);
 for(const width of [390,320]){await page.setViewportSize({width,height:700});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));}
 await page.setViewportSize({width:1440,height:850});
 await reread('inactive');const rereadObserved=await settlement(1,'eof','body-json');assert.equal(rereadObserved.status,200);assert.deepEqual(rereadObserved.data,fixture.inactive);assert.equal(await page.evaluate(()=>window.__wfD1DetailsObserve.count()),2);await field('Configured enable','Disabled');await field('Observed managed status','Inactive');await field('Configured / observed agreement','Matches');await field('Logging level','full');await field('Default incoming policy','reject');
 await reread('mismatch');await field('Configured enable','Disabled');await field('Observed managed status','Active');await field('Configured / observed agreement','Mismatch');
 await reread('pending');await panel.getByText(/Pending change: managed status observation deferred/).waitFor();await field('Observed managed status','Unknown');await field('Configured / observed agreement','Unknown');await field('Configured enable','Enabled');
 await reread('unknown');await panel.getByText(/Managed chain presence could not be observed/).waitFor();await field('Observed managed status','Unknown');
 for(const [k,msg] of [['unqualified','Installed UFW version is not qualified.'],['versionUnavailable','Installed UFW version could not be verified.'],['configurationUnavailable','Trusted configuration is unavailable or unsupported.'],['changed','Configuration or package version changed during the read.']]){await reread(k);await panel.getByText(msg,{exact:true}).waitFor();await panel.getByText('Configured values unavailable. No defaults inferred.').waitFor();await field('Configured enable','Unknown');assert.equal(await panel.locator('dl>div').count(),3);}
 for(const k of ['malformed','contradictory','oversize','failure']){await reread(k);await panel.getByRole('alert').waitFor();assert.equal(await panel.locator('dl').count(),0);assert.equal(await panel.getByText('Untrusted source secret diagnostic detail',{exact:true}).count(),0);}
 kind='delayed';await ready();const before=calls.length,started=page.waitForRequest(r=>r.url().endsWith('/firewall/status-details'));await refresh().click();await started;await panel.getByText('Reading trusted UFW status details…',{exact:true}).waitFor();await button('Overview').click();await panel.waitFor({state:'hidden'});if(releaseRead)releaseRead();await button('Firewall').click();await panel.waitFor();assert.equal(calls.length,before+1);assert.equal(await panel.locator('dl').count(),0);assert.equal(await read().count(),1);
 kind='active';await read().click();await field('Configured / observed agreement','Matches');
 await button('Overview').click();await panel.waitFor({state:'hidden'});const priorCalls=calls.length,priorRows=ruleReads;
 pendingState={pending:true,operation:'disable',actor:'fixture',changeId:'a'.repeat(48),deadlineUtc:Date.now()/1000+90,protectedPorts:[22,5443],before:['active'],after:['inactive']};delayPending=true;releasePending=undefined;await button('Firewall').click();await panel.waitFor();await page.waitForFunction(()=>document.querySelector('.ufw-status-details button')?.disabled===true);assert.equal(calls.length,priorCalls);assert.equal(ruleReads,priorRows);assert.ok(releasePending);delayPending=false;releasePending();await page.getByText(/Confirmation pending/).waitFor();await button('Close review').click();assert.equal(await page.locator('wf-firewall-rules-table').count(),0);const journal=JSON.stringify(pendingState);kind='delayedPending';releaseRead=undefined;await read().click();await panel.getByText('Reading trusted UFW status details…',{exact:true}).waitFor();assert.equal(calls.length,priorCalls+1);assert.equal(ruleReads,priorRows);await button('Review pending change').click();assert.equal(await button('Roll back now').isEnabled(),true);assert.deepEqual(mutations,[]);await button('Close review').click();assert.ok(releaseRead);releaseRead();await panel.getByText(/Pending change: managed status observation deferred/).waitFor();assert.equal(JSON.stringify(pendingState),journal);assert.equal(calls.length,priorCalls+1);pendingState={pending:false};await button('Overview').click();await panel.waitFor({state:'hidden'});await button('Firewall').click();await panel.waitFor();kind='active';await read().click();await field('Configured / observed agreement','Matches');
 await ready();kind='delayed';releaseRead=undefined;const startedSession=page.waitForRequest(r=>r.url().endsWith('/firewall/status-details'));await refresh().click();await startedSession;await panel.getByText('Reading trusted UFW status details…',{exact:true}).waitFor();const beforeRole=calls.length;await button('Sign out').click();await panel.waitFor({state:'hidden'});if(releaseRead)releaseRead();role='viewer';await login();await page.getByRole('heading',{name:/UFW rules/}).waitFor();assert.equal(await panel.count(),0);assert.equal(await page.getByRole('link',{name:'Status details',exact:true}).count(),0);assert.equal(calls.length,beforeRole);
 await button('Sign out').click();role='admin';mode='docker-lab';await login();await page.getByRole('heading',{name:/UFW rules/}).waitFor();assert.equal(await panel.count(),0);assert.equal(calls.length,beforeRole);
 await button('Sign out').click();mode='docker-writable-lab';kind='active';await login();await panel.waitFor();assert.equal(calls.length,beforeRole);await read().click();await field('Configured / observed agreement','Matches');
 const after=calls.length;await panel.getByText(/Snapshot stale/).waitFor({timeout:35000});assert.equal(calls.length,after);
 // Fresh document gives the bounded observer two actual negative reads.
 await page.reload();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await button('Firewall').click();await panel.waitFor();kind='oversize';await read().click();await panel.getByRole('alert').waitFor();const oversized=await settlement(0,'oversize','response-byte-limit');assert.equal(oversized.status,200);assert.equal(oversized.data,null);assert.ok(oversized.bytes<=2048);await ready();kind='malformed';await refresh().click();await panel.getByRole('alert').waitFor();const malformedObserved=await settlement(1,'eof','body-json');assert.equal(malformedObserved.status,200);assert.equal(malformedObserved.data.manageable,true);assert.equal(await panel.locator('dl').count(),0);assert.equal(await page.evaluate(()=>window.__wfD1DetailsObserve.count()),2);
 assert.deepEqual(mutations,[]);assert.deepEqual(errors,[]);
 console.log('PASS actual built Chromium D1 typed read-only status details: all configured values, observed active/inactive/unknown/mismatch, provenance, pending/unavailable, malformed/oversize/cooldown/stale, responsive, role/mode and cancelled late reads; fixed no-query GET only, zero mutation.');
}finally{await browser.close();await new Promise(r=>server.close(r));}
