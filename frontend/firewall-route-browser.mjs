
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {identity} from './firewall-fixture.mjs';
import {observePreviews,observePreviewClick} from './preview-observation.mjs';

const fixture=JSON.parse(await readFile('route-capability-fixture.json','utf8'));
const root=resolve('dist/wallforge/browser'),types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{try{
 const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+sep))throw Error('outside');
 const f=p===root?resolve(root,'index.html'):p;res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(await readFile(f));
}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:820}});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));await observePreviews(page);
 let cap=fixture.unqualified,rows=structuredClone(fixture.snapshot.rules),rev=1,auth=false,session,role='admin',posts=[],plan,pending,bad='',releaseHeld;
 const fmt=p=>p.map(([a,b])=>a===b?String(a):a+':'+b).join(',');
 const rowFor=r=>({family:r.family===4?'ipv4':'ipv6',action:r.action,protocol:r.protocol,source:r.source,destination:r.destination,direction:'route',interface:null,inputInterface:r.inputInterface,outputInterface:r.outputInterface,sourcePort:fmt(r.sourcePorts),destinationPort:fmt(r.destinationPorts),enabled:true,manageable:true,protected:false,reason:null,raw:null,rule:r});
 const ordered=()=>{let index=0;return rows.map((r,i)=>{
  const available=!r.rule||cap.routeSelectors.families.find(f=>f.family===r.rule.family)?.available;
  return {...r,identity:identity(rev*1000+i+1),position:r.enabled?++index:null,logicalPosition:i+1,manageable:available?r.manageable:false,reason:available?r.reason:'Forwarding or policy unavailable.'};
 });};
 const data=()=>({snapshot:identity(rev),rules:ordered(),toggleSupported:true,ruleCapabilities:cap});
 const raw=()=>ordered().filter(r=>r.enabled).map(r=>r.raw??'['+r.position+'] '+r.destination+' '+r.destinationPort+' '+r.action.toUpperCase()+' FWD '+r.source+' '+r.sourcePort);
 const exactBindings=(a,b)=>{
  const rs=[a,b].filter(r=>r?.direction==='route'),names=[...new Set(rs.flatMap(r=>[r.inputInterface,r.outputInterface]))].sort();
  const interfaceBindings=Object.fromEntries(names.map(n=>[n,cap.directionSelectors.interfaces.find(i=>i.name===n).index]));
  const keys=[...new Set(rs.map(r=>[r.family,r.inputInterface,r.outputInterface].join('\0')))].sort();
  const routeBindings=keys.map(key=>{const [f,inputInterface,outputInterface]=key.split('\0');return {family:Number(f),inputInterface,outputInterface,forwarding:true,reloadPolicyDigest:cap.routeSelectors.reloadPolicyDigest};});
  return {interfaceBindings,routeBindings};
 };
 await page.route('**/api/**',async route=>{
  const request=route.request(),path=new URL(request.url()).pathname,reply=(status,body)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
  if(path.endsWith('/csrf'))return reply(200,{token:auth?'bound':'anonymous',instance:auth?session.instance:null});
  if(path.endsWith('/login')){auth=true;session=fixtureSession('fixture',role,'native');return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}
  if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));
  if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/rules'))return reply(200,data());if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:raw(),error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/pending'))return reply(200,pending?.state??{pending:false});
  if(!path.includes('/changes/'))return reply(404,{});
  if(path.endsWith('/preview')&&request.method()==='GET')return reply(405,{error:'Test read is not preview POST'});
  assert.equal(request.method(),'POST');assert.equal(request.headers()['x-wallforge-csrf'],'bound');const body=request.postDataJSON();posts.push({path,body});
  if(path.endsWith('/preview')){
   if(bad==='transport')return route.abort('failed');
   if(bad==='malformedJson')return route.fulfill({status:200,contentType:'application/json',body:'{'});
   if(bad==='overflow')return route.fulfill({status:200,contentType:'application/json',body:' '.repeat(16385)});
   if(bad==='busy')return reply(409,{error:'Another firewall request is in progress.'});
   if(bad==='held'){await new Promise(r=>releaseHeld=r);try{return await reply(200,{notAPlan:true});}catch{return;}};
   const selected=ordered().find(r=>r.identity===body.identity)??null;
   if(body.operation!=='create'){assert.ok(selected?.manageable&&!selected.protected);assert.equal(body.snapshot,data().snapshot);assert.equal(body.index,selected.position);}
   const after=body.operation==='rule-enable'?selected.rule:body.rule;
   if(after){
    assert.equal(after.direction,'route');assert.equal(after.interface,null);assert.notEqual(after.inputInterface,after.outputInterface);
    assert.deepEqual([after.portStart,after.portEnd],[null,null]);assert.ok(after.sourcePorts.length&&after.destinationPorts.length);
    if([...after.sourcePorts,...after.destinationPorts].some(([a,b])=>[22,5443].some(p=>a<=p&&p<=b)))return reply(400,{error:'Management/SSH ports are protected in WallForge.'});
   }
   const before=selected?.rule??null;
   const transition={create:['absent','active'],update:['active','active'],delete:['active','absent'],'rule-enable':['disabled','active'],'rule-disable':['active','disabled'],'rule-discard':['disabled','absent']}[body.operation];
   plan={changeId:identity(posts.length).slice(-48),operation:body.operation,selectedRule:before,logicalPosition:selected?.logicalPosition??(rows.findIndex(r=>r.family==='ipv6')+1||rows.length+1),desiredTransition:{before:transition[0],after:transition[1]},before:selected?.enabled?raw()[selected.position-1]:null,after,...exactBindings(before,after),expiresIn:120,rollbackSeconds:90,protectedPorts:[22,5443],warning:'Verify connection.'};
   if(bad==='digest')return reply(200,{...plan,routeBindings:plan.routeBindings.map(b=>({...b,reloadPolicyDigest:'a'.repeat(64)}))});
   if(bad==='network')return reply(200,{...plan,after:{...after,destination:'198.18.42.2/32'}});
   return reply(200,plan);
  }
  assert.equal(body.changeId,pending?.state.changeId??plan.changeId);
  if(path.endsWith('/apply')){
   const previous=structuredClone(rows),before=raw();const pos=plan.logicalPosition-1;
   if(plan.operation==='create')rows.splice(pos,0,rowFor(plan.after));else if(plan.operation==='update')rows[pos]=rowFor(plan.after);
   else if(plan.operation==='delete'||plan.operation==='rule-discard')rows.splice(pos,1);else rows[pos].enabled=plan.operation==='rule-enable';
   rev++;
   pending={previous,state:{pending:true,operation:plan.operation,selectedRule:plan.selectedRule,resultRule:plan.after,logicalPosition:plan.logicalPosition,desiredTransition:plan.desiredTransition,actor:'fixture',changeId:plan.changeId,deadlineUtc:Date.now()/1000+90,protectedPorts:[22,5443],interfaceBindings:plan.interfaceBindings,routeBindings:plan.routeBindings,before,after:raw()}};
   return reply(200,bad==='pending'?{...pending.state,routeBindings:pending.state.routeBindings.map(b=>({...b,forwarding:false}))}:pending.state);
  }
  if(path.endsWith('/rollback')){rows=pending.previous;rev++;pending=null;return reply(200,{pending:false});}
  if(path.endsWith('/confirm')){pending=null;return reply(200,{pending:false});}
  throw Error('Unexpected mutation');
 });
 const button=name=>page.getByRole('button',{name,exact:true}),modal=page.locator('dialog.firewall-dialog');
 const field=name=>modal.getByLabel(name,{exact:true}),ready=()=>page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
 const login=async()=>{await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture');await button('Sign in').click();await button('Firewall').click();};
 const open=async()=>{await ready();await button('Add rule').click();await field('Direction').waitFor();assert.ok(await modal.evaluate(e=>e.matches(':modal')));};
 const cancel=async()=>{await button('Cancel editing').click();await modal.waitFor({state:'hidden'});};
 const route=async()=>{await field('Direction').selectOption('route');await field('Ingress interface').waitFor();assert.deepEqual(await field('Protocol').locator('option').evaluateAll(o=>o.map(x=>x.value)),['tcp','udp']);assert.equal(await button('Preview change').isEnabled(),false);};
 const fill=async r=>{await field('Ingress interface').selectOption(r.inputInterface);await field('Egress interface').selectOption(r.outputInterface);await field('Source IP/CIDR').fill(r.source);await field('Destination IP/CIDR').fill(r.destination);await field('Source ports (required)').fill(fmt(r.sourcePorts));await field('Destination ports').fill(fmt(r.destinationPorts));};
 const preview=async(status=200)=>observePreviewClick(page,button('Preview change'),status);
 const apply=async(del=false)=>{const a=button(del?'Delete with rollback':'Apply with rollback');await a.waitFor();assert.equal(await a.isEnabled(),false);await modal.getByLabel(/understand the risks/).check();await a.click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button(del?'Confirm deletion':'Confirm change').isEnabled(),false);};
 const rollback=async()=>{await button('Roll back now').click();await ready();};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await ready();
 assert.equal(await button('Disable UFW').isEnabled(),false);assert.equal(await button('Edit rule 3').isEnabled(),false);assert.equal(await button('Edit rule 4').isEnabled(),false);
 await page.getByLabel('Rule direction',{exact:true}).selectOption('route');await page.getByLabel('Rule interface',{exact:true}).selectOption('wf-alt');await page.getByText(/1 of 4 rules/).waitFor();await button('Clear filters').click();
 // The opaque fixture is read-only and unqualified. Simulate local-console removal outside the product before any route mutations.
 rows=rows.filter(r=>r.rule!==null).sort((a,b)=>a.family.localeCompare(b.family));cap=fixture.qualified;rev++;await button('Refresh rules').click();await page.waitForFunction(()=>document.querySelector('[aria-label="Edit rule 1"]')?.disabled===false);
 await open();await route();await field('Ingress interface').selectOption('wf-in');await page.waitForFunction(()=>document.querySelector('select[name=outputInterface] option[value="wf-in"]')?.disabled===true);
 await fill(fixture.create);await field('Destination IP/CIDR').fill('198.18.40.0/24');assert.equal(await button('Preview change').isEnabled(),false);
 await field('Destination IP/CIDR').fill(fixture.create.destination);
 await field('Source ports (required)').fill('22');await preview(400);await modal.getByRole('alert').filter({hasText:'Management/SSH ports'}).waitFor();
 await field('Source ports (required)').fill('20005');await field('Destination ports').fill('5443');await preview(400);await modal.getByRole('alert').filter({hasText:'Management/SSH ports'}).waitFor();await field('Destination ports').fill('20002');const accepted=await preview();assert.deepEqual(accepted.request.rule,fixture.create);assert.deepEqual(accepted.response.routeBindings,fixture.createBindings);await apply();await modal.getByText(/policy [a-f0-9]{64}/).waitFor();await rollback();
 // Replacement must carry the selected old and new exact ordered pairs.
 await button('Edit rule 1').click();await field('Ingress interface').waitFor();assert.equal(await field('IP version').isDisabled(),true);await fill(fixture.replacement);
 const replacement=await preview();assert.deepEqual(replacement.response.routeBindings,fixture.routeBindings);assert.deepEqual(replacement.response.interfaceBindings,fixture.interfaceBindings);await apply();await rollback();
 // Corrupt policy proof, rejected before Apply. No mutation replay.
 await open();await route();await fill(fixture.create);bad='digest';await preview();await modal.waitFor({state:'hidden'});assert.equal(await button('Apply with rollback').count(),0);bad='';await button('Refresh rules').click();
 await open();await route();await fill(fixture.create);bad='network';await preview();await modal.getByText(/Host rule preview could not be verified/).waitFor();assert.equal(await button('Apply with rollback').count(),0);bad='';
 await preview();bad='pending';await apply();await modal.getByText(/Pending scope could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);bad='';await rollback();
 // The exact route participates in the existing individual desired-state
 // lifecycle. Every confirmation is explicit; rollback remains independently
 // available, including disabled discard (no active enforcement).
 const selectedAction=async(name,op,del=false)=>{
  await button(name).click();const observed=await preview();assert.equal(observed.request.operation,op);assert.deepEqual(observed.response.selectedRule,fixture.v4);assert.deepEqual(observed.response.routeBindings,exactBindings(fixture.v4,null).routeBindings);await apply(del);
 };
 const confirm=async()=>{await modal.getByLabel(/I verified external connectivity/).check();await button('Confirm change').click();await ready();};
 await selectedAction('Disable rule 1','rule-disable');await confirm();
 await selectedAction('Enable rule 1','rule-enable');await rollback();
 await selectedAction('Discard disabled rule 1','rule-discard');await rollback();
 await selectedAction('Enable rule 1','rule-enable');await confirm();
 await selectedAction('Delete rule 1','delete',true);await rollback();
 // Test-only original handler proof: real packaged Angular, exact POST,
 // expected conflict JSON EOF, malformed/overflow/transport refusals.
 await open();await route();await fill(fixture.create);
 const count=()=>page.evaluate(()=>window.__wfAcceptancePreviews.count());
 const applyCount=posts.filter(p=>p.path.endsWith('/apply')).length;
 const beforeGet=await count();const onlyGet=await page.evaluate(async()=>{const r=await fetch('/api/host/firewall/changes/preview',{cache:'no-store'});return r.status;});assert.equal(onlyGet,405);assert.equal(await count(),beforeGet);
 bad='busy';const busy=await preview(409);assert.equal(busy.response.error,'Another firewall request is in progress.');await modal.waitFor({state:'hidden'});await ready();await open();await route();await fill(fixture.create);
 for(const [kind,event,classification] of [['malformedJson','eof','invalid-json'],['overflow','oversize','response-byte-limit'],['transport','fetch-rejection','fetch-rejected']]){
  const offset=await count(),priorPosts=posts.length;bad=kind;await button('Preview change').click();await page.waitForFunction(i=>window.__wfAcceptancePreviews.settled(i),offset);const observed=await page.evaluate(i=>window.__wfAcceptancePreviews.take(i),offset);assert.equal(observed.event,event);assert.equal(observed.classification,classification);assert.equal(observed.data,null);assert.ok(observed.bytes<=16384);assert.equal(await count(),offset+1);assert.equal(posts.length,priorPosts+1);console.log('Preview observer negative '+kind+' '+observed.event+' '+observed.classification);if(kind==='transport'){await page.getByRole('heading',{name:'Session verification required'}).waitFor();assert.equal(await button('Apply with rollback').count(),0);await button('Retry session check').click();await button('Firewall').click();await ready();await open();await route();await fill(fixture.create);}else{await modal.getByRole('alert').waitFor();assert.equal(await button('Apply with rollback').count(),0);}
 }
 // Manual valid click must produce a fresh record; no auto retry or cached
 // observed payload. A deliberately extra mock preview POST is detected, not
 // replayed by observer. This mock operation is never applied.
 // A same-app session-continuity hint cancels the real Angular subscriber.
 bad='held';releaseHeld=undefined;const abortOffset=await count(),abortPosts=posts.length;const started=page.waitForRequest(r=>r.method()==='POST'&&r.url().endsWith('/changes/preview'));await button('Preview change').click();await started;await page.waitForFunction(i=>window.__wfAcceptancePreviews.count()===i+1,abortOffset);await new Promise((resolve,reject)=>{let n=0;const timer=setInterval(()=>{if(releaseHeld||++n>100){clearInterval(timer);releaseHeld?resolve():reject(Error('held preview not reached'));}},20);});
 await page.evaluate(()=>{const channel=new BroadcastChannel('wallforge-session-state');channel.postMessage('changed');channel.close();});await page.waitForFunction(i=>window.__wfAcceptancePreviews.settled(i),abortOffset);const aborted=await page.evaluate(i=>window.__wfAcceptancePreviews.take(i),abortOffset);assert.equal(aborted.event,'abort');assert.equal(aborted.classification,'original-signal-abort');assert.equal(aborted.data,null);assert.equal(posts.length,abortPosts+1);releaseHeld();await button('Firewall').click();await ready();assert.equal(await button('Apply with rollback').count(),0);await open();await route();await fill(fixture.create);console.log('PASS actual Angular original signal abort, no replay or stale preview');
 bad='';const fresh=await preview();assert.deepEqual(fresh.request.rule,fixture.create);await button('Apply with rollback').waitFor();await cancel();
 await open();await route();await fill(fixture.create);const extraBefore=await count(),extraPosts=posts.length;
 const duplicateAction={click:async()=>{await button('Preview change').click();await page.evaluate(async rule=>{const r=await fetch('/api/host/firewall/changes/preview',{method:'POST',headers:{'Content-Type':'application/json','X-WallForge-CSRF':'bound'},body:JSON.stringify({operation:'create',index:null,rule}),signal:AbortSignal.timeout(5000)});await r.json();},fixture.create);}};
 await assert.rejects(observePreviewClick(page,duplicateAction),/exactly one application preview POST/);assert.equal(await count(),extraBefore+2);assert.equal(posts.length,extraPosts+2);assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,applyCount);await cancel();
 console.log('PASS original preview reader EOF success/409, malformed/overflow/transport failure, exact fresh manual result, ignored GET and extra POST rejection; no apply or replay');
 // Unqualified inventory and missing eligible pair must not offer routed choice.
 cap=fixture.unqualified;rev++;await button('Refresh rules').click();await page.waitForFunction(()=>document.querySelector('[aria-label="Edit rule 1"]')?.disabled===true);await open();assert.deepEqual(await field('Direction').locator('option').evaluateAll(o=>o.map(x=>x.value)),['in','out']);await cancel();
 cap=fixture.only6;rev++;await button('Refresh rules').click();await page.waitForFunction(()=>document.querySelector('[aria-label="Edit rule 3"]')?.disabled===false);await open();assert.deepEqual(await field('Direction').locator('option').evaluateAll(o=>o.map(x=>x.value)),['in','out']);await field('IP version').selectOption({label:'IPv6'});await route();await page.setViewportSize({width:320,height:700});assert.ok(await modal.evaluate(e=>{const r=e.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth+1&&r.top>=0&&r.bottom<=innerHeight+1;}));await page.keyboard.press('Escape');await modal.waitFor({state:'hidden'});
 await button('Sign out').click();role='viewer';await login();await page.getByRole('cell').filter({hasText:'Routed (FORWARD)'}).first().waitFor();assert.equal(await button('Add rule').count(),0);assert.equal(await button('Edit rule 1').count(),0);
 assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,8);assert.equal(posts.filter(p=>p.path.endsWith('/rollback')).length,6);assert.equal(posts.filter(p=>p.path.endsWith('/confirm')).length,2);
 assert.deepEqual(errors,[]);console.log('PASS actual Chromium P2B exact backend family capability, routed modal/links/networks, both protected selectors, ordered replacement bindings, stale/malformed proof, explicit confirmation/rollback and disabled lifecycle, filters, read-only and mobile');
}finally{await browser.close();await new Promise(r=>server.close(r));}
