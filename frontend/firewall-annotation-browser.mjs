
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {identity} from './firewall-fixture.mjs';
import {observePreviews,observePreviewClick} from './preview-observation.mjs';

const fixture=JSON.parse(await readFile('annotation-capability-fixture.json','utf8'));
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
 let cap=fixture.unavailable.ruleCapabilities,rows=structuredClone(fixture.unavailable.rules),rev=1,auth=false,session,role='admin',posts=[],plan,pending,bad='';
 const fmt=p=>p?.map(([a,b])=>a===b?String(a):a+':'+b).join(',')||null;
 const rowFor=r=>({family:r.family===4?'ipv4':'ipv6',action:r.action,protocol:r.protocol,source:r.source,destination:r.destination,direction:r.direction??'in',interface:r.interface??null,inputInterface:null,outputInterface:null,sourcePort:fmt(r.sourcePorts),destinationPort:fmt(r.destinationPorts)??String(r.portStart),enabled:true,manageable:true,protected:false,reason:null,raw:null,rule:r});
 const ordered=()=>{let index=0;return rows.map((r,i)=>({...r,identity:identity(rev*1000+i+1),position:r.enabled?++index:null,logicalPosition:i+1}));};
 const data=()=>({snapshot:identity(rev),rules:ordered(),toggleSupported:true,ruleCapabilities:cap});
 const raw=()=>ordered().filter(r=>r.enabled).map(r=>r.raw??'['+r.position+'] '+r.destinationPort+' '+r.action.toUpperCase()+' '+(r.direction==='out'?'OUT':'IN')+' '+r.source+(r.rule?.logMode&&r.rule.logMode!=='none'?' ('+r.rule.logMode+')':'')+(r.rule?.comment?' # '+r.rule.comment:''));
 const exactBindings=(a,b)=>({interfaceBindings:Object.fromEntries([...new Set([a,b].map(r=>r?.interface).filter(Boolean))].map(n=>[n,cap.directionSelectors.interfaces.find(i=>i.name===n).index])),routeBindings:[]});
 await page.route('**/api/**',async route=>{
  const request=route.request(),path=new URL(request.url()).pathname,reply=(status,body)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
  if(path.endsWith('/csrf'))return reply(200,{token:auth?'bound':'anonymous',instance:auth?session.instance:null});
  if(path.endsWith('/login')){auth=true;session=fixtureSession('fixture',role,'native');return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}
  if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));
  if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/rules'))return reply(200,data());if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:raw(),error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/pending'))return reply(200,pending?(bad==='unknownOp'?{...pending.state,operation:'invented'}:bad==='missingOp'?{...pending.state,operation:undefined}:bad==='differentId'?{...pending.state,changeId:identity(99999).slice(-48),selectedRule:fixture.base,resultRule:fixture.base}:bad==='missingId'?{...pending.state,changeId:undefined,selectedRule:fixture.base,resultRule:fixture.base}:bad==='strippedPending'?{...pending.state,selectedRule:fixture.base,resultRule:fixture.base}:pending.state):{pending:false});
  if(!path.includes('/changes/'))return reply(404,{});
  assert.equal(request.method(),'POST');assert.equal(request.headers()['x-wallforge-csrf'],'bound');const body=request.postDataJSON();posts.push({path,body});
  if(path.endsWith('/preview')){
   const selected=ordered().find(r=>r.identity===body.identity)??null;
   if(body.operation!=='create'){assert.ok(selected?.manageable&&!selected.protected);assert.equal(body.snapshot,data().snapshot);assert.equal(body.index,selected.position);}
   let after=body.operation==='rule-enable'?selected.rule:body.rule;
   if(after?.logMode==='none'&&after.comment===null){const {logMode,comment,...canonical}=after;after=canonical;}
   const before=selected?.rule??null;
   if(before?.logMode&&body.operation==='update'){assert.ok(Object.hasOwn(body.rule,'logMode'));assert.ok(Object.hasOwn(body.rule,'comment'));}
   const transition={create:['absent','active'],update:['active','active'],delete:['active','absent'],'rule-enable':['disabled','active'],'rule-disable':['active','disabled'],'rule-discard':['disabled','absent']}[body.operation];
   plan={changeId:identity(posts.length).slice(-48),operation:body.operation,selectedRule:before,logicalPosition:selected?.logicalPosition??(rows.findIndex(r=>r.family==='ipv6')+1||rows.length+1),desiredTransition:{before:transition[0],after:transition[1]},before:selected?.enabled?raw()[selected.position-1]:null,after,...exactBindings(before,after),expiresIn:120,rollbackSeconds:90,protectedPorts:[22,2222,5443],warning:'Verify connection.'};
   if(bad==='stripped'){const {logMode,comment,...stripped}=after;return reply(200,{...plan,after:stripped});}
   if(bad==='protected')return reply(200,{...plan,protectedPorts:[22,18080,5443]});
   if(bad==='source')return reply(200,{...plan,after:{...after,source:'198.18.9.0/24'}});
   if(bad==='destination')return reply(200,{...plan,after:{...after,destination:'198.18.9.0/24'}});
   if(bad==='canonical')return reply(200,{...plan,after:{...after,source:'198.18.1.0/24',destination:'198.18.2.0/24'}});
   if(bad==='selected')return reply(200,{...plan,selectedRule:fixture.base});
   return reply(200,plan);
  }
  assert.equal(body.changeId,pending?.state.changeId??plan.changeId);
  if(path.endsWith('/apply')){
   const previous=structuredClone(rows),before=raw();const pos=plan.logicalPosition-1;
   if(plan.operation==='create')rows.splice(pos,0,rowFor(plan.after));else if(plan.operation==='update')rows[pos]=rowFor(plan.after);
   else if(plan.operation==='delete'||plan.operation==='rule-discard')rows.splice(pos,1);else rows[pos].enabled=plan.operation==='rule-enable';
   rev++;
   pending={previous,state:{pending:true,operation:plan.operation,selectedRule:plan.selectedRule,resultRule:plan.after,logicalPosition:plan.logicalPosition,desiredTransition:plan.desiredTransition,actor:'fixture',changeId:plan.changeId,deadlineUtc:Date.now()/1000+90,protectedPorts:[22,5443],interfaceBindings:plan.interfaceBindings,routeBindings:plan.routeBindings,before,after:raw()}};
   if(bad==='lostApply'){bad='strippedPending';return route.abort('failed');}
   return reply(200,bad==='pending'?{...pending.state,resultRule:{...pending.state.resultRule,comment:undefined}}:bad==='strippedPending'?{...pending.state,selectedRule:fixture.base,resultRule:fixture.base}:pending.state);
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
 const preview=async(status=200)=>observePreviewClick(page,button('Preview change'),status);
 const apply=async(del=false)=>{const a=button(del?'Delete with rollback':'Apply with rollback');await a.waitFor();assert.equal(await a.isEnabled(),false);await modal.getByLabel(/understand the risks/).check();await a.click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button(del?'Confirm deletion':'Confirm change').isEnabled(),false);};
 const rollback=async()=>{await button('Roll back now').click();await ready();};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await ready();
 assert.equal(await button('Edit rule 2').isEnabled(),false);assert.equal(await button('Disable UFW').isEnabled(),false);
 await open();assert.equal(await field('Per-rule logging').count(),0);await modal.getByText(/Per-rule annotations unavailable/).waitFor();await cancel();
 cap=fixture.snapshot.ruleCapabilities;rows=structuredClone(fixture.snapshot.rules);rev++;await button('Refresh rules').click();await page.waitForFunction(()=>document.querySelector('[aria-label="Edit rule 2"]')?.disabled===false);
 await page.getByText('Logging: log · Comment: Rule 42 - سلام',{exact:true}).waitFor();
 await page.getByLabel('Filter rules').fill('سلام');await page.getByText(/1 of 3 rules/).waitFor();await button('Clear filters').click();
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();
 assert.equal(await field('Per-rule logging').inputValue(),'log');assert.equal(await field('Comment (optional)').inputValue(),'Rule 42 - سلام');
 assert.equal(await field('Direction').locator('option[value="route"]').evaluate(e=>e.disabled),true);
 assert.deepEqual(await field('Protocol').locator('option').evaluateAll(o=>o.map(x=>x.value)),['tcp','udp']);
 await field('Comment (optional)').fill('é'.repeat(49));assert.equal(await button('Preview change').isEnabled(),false);
 await field('Comment (optional)').fill('log-all');assert.equal(await button('Preview change').isEnabled(),false);
 await field('Comment (optional)').fill('All matching');await field('Per-rule logging').selectOption('log-all');
 bad='stripped';await preview();await modal.getByRole('alert').filter({hasText:'could not be verified'}).waitFor();assert.equal(await button('Apply with rollback').count(),0);
 bad='protected';await preview();await modal.getByRole('alert').filter({hasText:'could not be verified'}).waitFor();assert.equal(await button('Apply with rollback').count(),0);
 for(const corrupt of ['source','destination']){bad=corrupt;await preview();await modal.getByRole('alert').filter({hasText:'could not be verified'}).waitFor();assert.equal(await button('Apply with rollback').count(),0);}
 bad='';const exact=await preview();assert.deepEqual(exact.request.rule,fixture.replacement);await modal.getByText(/After Logging: log-all/).waitFor();await apply();await modal.getByText(/Logging: log-all · Comment: All matching/).first().waitFor();await rollback();
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('none');await field('Comment (optional)').fill('');
 for(const corrupt of ['source','destination']){bad=corrupt;await preview();await modal.getByRole('alert').filter({hasText:'could not be verified'}).waitFor();assert.equal(await button('Apply with rollback').count(),0);}
 bad='';const clear=await preview();assert.deepEqual(clear.request.rule,{...fixture.base,logMode:'none',comment:null});assert.deepEqual(clear.response.after,fixture.base);await modal.getByText(/After Logging: none · Comment: none/).waitFor();await apply();await rollback();
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
 await preview();bad='pending';await apply();await modal.getByText(/Pending scope could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);await rollback();bad='';
 // A wholly stripped apply result and continued stripped pending GET are
 // otherwise legacy-shaped. Keep this change recovery-only across checks/views.
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
 await preview();bad='strippedPending';await apply();await modal.getByText(/Pending scope could not be verified/).waitFor();
 const strippedRead=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await strippedRead).status(),200);
 await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);assert.equal(await modal.getByLabel(/verified external connectivity/).isEnabled(),false);
 await modal.getByRole('button',{name:'Close review',exact:true}).click();await button('Overview').click();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
 await page.reload();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
 await page.addInitScript(()=>{if(window.name!=='wf-storage-block')return;window.name='';const read=Storage.prototype.getItem;Storage.prototype.getItem=function(key){if(key==='wf-recovery-only')throw Error('Storage unavailable');return read.call(this,key);};});await page.evaluate(()=>window.name='wf-storage-block');
 await page.reload();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
 bad='';const exactRead=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await exactRead).status(),200);
 // Deliberately recovery-only even after a correct response: explicit rollback.
 await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);await rollback();await page.reload();await button('Firewall').click();await ready();
 // A valid annotated apply may also be corrupted only on a later GET.
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
 await preview();await apply();bad='strippedPending';const late=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await late).status(),200);
 await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);await rollback();bad='';
 // Different or missing pending ID cannot evade the prior annotation proof.
 for(const corrupt of ['differentId','missingId']){
   await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
   await preview();await apply();bad=corrupt;const altered=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await altered).status(),200);
   await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
   // Correct read recovers exact ID for rollback only; do not mutate a forged ID.
   bad='';const recovered=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await recovered).status(),200);assert.equal(await button('Confirm change').isEnabled(),false);await rollback();
 }
 // Valid apply, no prior corrupted response: a remount/reload must not
 // lose the annotated expectation before the first stripped GET.
 for(const remount of ['view','reload']){
   await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
   await preview();await apply();assert.equal(await page.evaluate(()=>sessionStorage.getItem('wf-recovery-only')),'1');bad='strippedPending';await modal.getByRole('button',{name:'Close review',exact:true}).click();
   if(remount==='view'){await button('Overview').click();await button('Firewall').click();}else{await page.reload();await button('Firewall').click();}
   await page.getByText(/Confirmation pending/).waitFor();await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);await rollback();bad='';
 }
 // Transient dispatch-only storage write denial: no mutation sent at all.
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');await preview();
 await page.evaluate(()=>{const write=Storage.prototype.setItem;Storage.prototype.setItem=function(key,value){if(key==='wf-recovery-only')throw Error('Quota exceeded');return write.call(this,key,value);};});
 const refusedBefore=posts.filter(p=>p.path.endsWith('/apply')).length;await modal.getByLabel(/understand the risks/).check();await button('Apply with rollback').click();
 await modal.getByText('Recovery marker unavailable. No change applied; retry preview.').waitFor();assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,refusedBefore);assert.equal(await page.evaluate(()=>sessionStorage.getItem('wf-recovery-only')),'0');assert.equal(await button('Preview change').isEnabled(),true);
 // Reload restores writable storage, and no pending mutation exists.
 await page.reload();await button('Firewall').click();await ready();assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,refusedBefore);
 // Existing pending journal with readable marker storage but unavailable
 // writes at startup must be recovery-only even if the marker is absent.
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');await preview();await apply();
 await page.evaluate(()=>{sessionStorage.setItem('wf-recovery-only','0');window.name='wf-storage-write-block';});
 await page.addInitScript(()=>{if(window.name!=='wf-storage-write-block')return;window.name='';const write=Storage.prototype.setItem;Storage.prototype.setItem=function(key,value){if(key==='wf-recovery-only')throw Error('Quota exceeded');return write.call(this,key,value);};});
 bad='strippedPending';await page.reload();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);await rollback();bad='';await page.reload();await button('Firewall').click();await ready();
 // Lost HTTP reply after the host applies: subsequent stripped GET cannot
 // authorize, and the actual apply POST must not be replayed.
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
 await preview();const appliesBefore=posts.filter(p=>p.path.endsWith('/apply')).length;bad='lostApply';
 await button('Apply with rollback').waitFor();await modal.getByLabel(/understand the risks/).check();await button('Apply with rollback').click();
 await page.getByRole('heading',{name:'Session verification required'}).waitFor();await button('Retry session check').click();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();
 await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
 assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,appliesBefore+1);await rollback();bad='';
 // Unknown/missing operation on a refreshed pending GET must never become confirmable.
 await button('Edit rule 2').click();await field('Per-rule logging').waitFor();await field('Per-rule logging').selectOption('log-all');
 await preview();await apply();
 for(const corrupt of ['unknownOp','missingOp']){
   bad=corrupt;const observed=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await observed).status(),200);
   await modal.getByText('Unverified pending rule. Check status or roll back.').waitFor();assert.equal(await modal.getByLabel(/verified external connectivity/).isEnabled(),false);assert.equal(await button('Confirm change').isEnabled(),false);
 }
 await rollback();bad='';
 await button('Disable rule 2').click();await preview();await apply();await modal.getByLabel(/verified external connectivity/).check();await button('Confirm change').click();await ready();
 assert.equal(await button('Edit rule 2').isEnabled(),false);await button('Enable rule 2').click();await preview();await apply();await rollback();
 await button('Enable rule 2').click();await preview();await apply();await modal.getByLabel(/verified external connectivity/).check();await button('Confirm change').click();await ready();
 await button('Delete rule 2').click();await preview();await apply(true);await rollback();
 await open();await field('Protocol').selectOption('gre');assert.equal(await field('Per-rule logging').count(),0);await cancel();
 // Explicit creation: comment-only metadata, new IPv4 TCP port; no raw CLI or named services.
 await open();await field('First port').fill('18401');await field('Last port').fill('18401');await field('Comment (optional)').fill('Metadata only');
 await field('Source IP/CIDR').fill('198.18.1.42/24');await field('Destination IP/CIDR').fill('198.18.2.81/24');bad='canonical';const normalized=await preview();assert.equal(normalized.response.after.source,'198.18.1.0/24');assert.equal(normalized.response.after.destination,'198.18.2.0/24');await button('Apply with rollback').waitFor();await cancel();bad='';
 await open();await field('First port').fill('18401');await field('Last port').fill('18401');await field('Comment (optional)').fill('Metadata only');
 const created=await preview();assert.equal(created.request.rule.logMode,'none');assert.equal(created.request.rule.comment,'Metadata only');assert.equal(created.request.rule.portStart,18401);await apply();await rollback();
 // Existing outbound IPv6/UDP attributes survive opening and edits; no family change.
 await button('Edit rule 3').click();await field('Per-rule logging').waitFor();assert.equal(await field('IP version').isDisabled(),true);assert.equal(await field('Protocol').inputValue(),'udp');assert.equal(await field('Comment (optional)').inputValue(),'IPv6 UDP');await field('Per-rule logging').selectOption('log');
 const out=await preview();assert.deepEqual(out.request.rule,{...fixture.outbound,logMode:'log'});await apply();await rollback();
 // A host-reported external/unverified annotation stays read-only and blocks global control.
 rows=[...rows,{...rows[0],position:4,logicalPosition:4,identity:identity(99999),rule:null,direction:null,interface:null,protocol:null,action:null,source:null,destination:null,sourcePort:null,destinationPort:null,protected:true,manageable:false,reason:'Unsupported or unverified UFW rule; use local console.',raw:'[ 4] external ALLOW IN Anywhere (log) # unknown!'}];rev++;await button('Refresh rules').click();await page.getByText('Unsupported or unverified UFW rule; use local console.').waitFor();assert.equal(await button('Edit rule 4').isEnabled(),false);assert.equal(await button('Disable UFW').isEnabled(),false);

 assert.equal(errors.length,0,errors.join('; '));console.log('PASS P2C actual built browser: exact scoped annotation edit, explicit clearing, invalid UTF-8 bytes/reserved comments, failed preview/pending, disable/enable/delete, read-only qualification and filters.');
}finally{await browser.close();await new Promise(r=>server.close(r));}
