// Actual Chromium against a fixture generated from the exact #71 backend functions.
// No live system mutation here; paired installed-native acceptance is separate.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {ruleSnapshot,identity} from './firewall-fixture.mjs';
const fixture=JSON.parse(await readFile('port-selector-fixture.json','utf8')),p0=JSON.parse(await readFile('protocol-capability-fixture.json','utf8'));
const root=resolve('dist/wallforge/browser'),types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{try{const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+'/'))throw Error('outside');const f=p===root?resolve(root,'index.html'):p,body=await readFile(f);res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(body);}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:820}});
 let auth=false,session,cap=fixture.qualified,rev=1,posts=[],draft=null,pending=null,badPreview=false,desired=structuredClone(fixture.authoritativeRows);
 const portless=proto=>['ipv6','esp','ah','igmp','gre','vrrp'].includes(proto),fmt=arr=>arr.map(([a,b])=>a===b?String(a):a+':'+b).join(',')||'any';
 const rows=()=>{let index=0;return desired.map((r,i)=>{
  const unqualified=r.rule?.sourcePorts!==undefined&&cap?.portSelectors?.available!==true;
  return {...r,identity:identity(rev*1000+i+1),position:r.enabled?++index:null,logicalPosition:i+1,manageable:unqualified?false:r.manageable,reason:unqualified?'Expanded selectors not qualified for installed UFW version.':r.reason};
 });};
 const snapshot=()=>({...ruleSnapshot(rows(),rev,true),...(cap===undefined?{}:{ruleCapabilities:cap})});
 const raw=()=>rows().filter(r=>r.enabled).map(r=>r.raw??`[${r.position}] ${r.destinationPort} ${r.action} ${r.protocol} ${r.sourcePort}`);
 const transitions={delete:{before:'active',after:'absent'},'rule-disable':{before:'active',after:'disabled'},'rule-enable':{before:'disabled',after:'active'},'rule-discard':{before:'disabled',after:'absent'}};
 const rowFor=(r)=>({family:r.family===4?'ipv4':'ipv6',action:r.action,protocol:r.protocol,source:r.source,destination:r.destination,sourcePort:portless(r.protocol)?null:fmt(r.sourcePorts??[]),destinationPort:portless(r.protocol)?null:fmt(r.destinationPorts??[[r.portStart,r.portEnd]]),enabled:true,manageable:true,protected:false,reason:null,raw:null,rule:r});
 await page.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname, method=route.request().method(),reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture',instance:auth?session.instance:null});if(path.endsWith('/login')){auth=true;session=fixtureSession('fixture','admin','native');return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/rules'))return reply(200,snapshot());if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:raw(),error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/pending'))return reply(200,pending?.state??{pending:false});if(path.includes('/changes/')){
    assert.equal(method,'POST');assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture');const body=route.request().postDataJSON();posts.push({path,body});
    if(path.endsWith('/preview')){
      const row=rows().find(r=>r.identity===body.identity),r=body.rule,transition=transitions[body.operation];
      if(body.operation!=='create'){assert.ok(row&&!row.protected&&row.manageable);assert.equal(body.snapshot,snapshot().snapshot);assert.equal(body.index,row.position);}
      if(r?.sourcePorts!==undefined){
        assert.equal(cap?.portSelectors?.available,true);assert.ok(['tcp','udp'].includes(r.protocol));assert.deepEqual([r.portStart,r.portEnd],[null,null]);assert.ok(r.destinationPorts.length);
        for(const set of [r.sourcePorts,r.destinationPorts]){let last=0,units=0;for(const [a,b] of set){assert.ok(a>last&&a<=b&&b<=65535);units+=a===b?1:2;last=b;}assert.ok(units<=15);}
      }
      draft={changeId:identity(posts.length).slice(-48),operation:body.operation,selectedRule:row?.rule??null,logicalPosition:row?.logicalPosition??null,desiredTransition:transition,before:row?.enabled?raw()[row.position-1]:null,after:body.operation==='rule-enable'?row.rule:r,expiresIn:120,rollbackSeconds:90,protectedPorts:[22,5443],warning:'Verify connection.'};
      return reply(200,badPreview&&r?.sourcePorts?{...draft,after:{...r,sourcePorts:[[3333,3333]]}}:draft);
    }
    assert.equal(body.changeId,pending?.state.changeId??draft.changeId);
    if(path.endsWith('/apply')){
      const previous=structuredClone(desired),before=raw();const pos=draft.logicalPosition-1;
      if(draft.operation==='create')desired.push(rowFor(draft.after));else if(draft.operation==='update')desired[pos]=rowFor(draft.after);else if(draft.operation==='rule-discard'||draft.operation==='delete')desired.splice(pos,1);else desired[pos].enabled=draft.operation==='rule-enable';
      rev++;
      pending={previous,state:{pending:true,operation:draft.operation,selectedRule:draft.selectedRule,resultRule:draft.after,logicalPosition:draft.logicalPosition,desiredTransition:draft.desiredTransition,actor:'fixture',changeId:draft.changeId,deadlineUtc:Date.now()/1000+90,protectedPorts:[22,5443],before,after:raw()}};
      return reply(200,pending.state);
    }
    if(path.endsWith('/rollback')){desired=pending.previous;rev++;pending=null;return reply(200,{pending:false});}
    if(path.endsWith('/confirm')){pending=null;return reply(200,{pending:false});}
    throw Error('Unexpected mutation');
  }return reply(404,{});
 });
 const button=name=>page.getByRole('button',{name,exact:true}),modal=()=>page.locator('dialog.firewall-dialog');
 const source=()=>modal().getByLabel('Source ports (optional)',{exact:true}),dest=()=>modal().getByLabel('Destination ports',{exact:true}),proto=()=>modal().getByLabel('Protocol',{exact:true});
 const advanced=()=>button('Use source and destination port lists');
 const open=async()=>{await button('Add rule').click();await proto().waitFor();assert.equal(await modal().evaluate(e=>e.matches(':modal')),true);};
 const cancel=async()=>{await button('Cancel editing').click();await modal().waitFor({state:'hidden'});};
 const refresh=async(next)=>{cap=next;rev++;const reply=page.waitForResponse(r=>r.url().endsWith('/firewall/rules')&&r.status()===200);await button('Refresh rules').click();await reply;await page.waitForFunction(qualified=>{const edit=document.querySelector('[aria-label="Edit rule 2"]'),add=Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='Add rule');return edit&&add&&!add.disabled&&edit.disabled!==qualified;},next?.portSelectors?.available===true);};
 const previewDisabled=async()=>{await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Preview change'&&b.disabled),undefined,{timeout:3000});assert.equal(await button('Preview change').isEnabled(),false);};
 const preview=async()=>{await button('Preview change').click();await button('Apply with rollback').waitFor();assert.equal(await button('Apply with rollback').isEnabled(),false);};
 const apply=async()=>{await modal().getByLabel(/understand the risks/).check();await button('Apply with rollback').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);};
 const rollback=async()=>{await button('Roll back now').click();await button('Add rule').waitFor();};
 const confirm=async()=>{await page.getByLabel(/verified external connectivity/).check();await button('Confirm change').click();await button('Add rule').waitFor();};
 const login=async()=>{await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture');await button('Sign in').click();await button('Firewall').click();};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await page.getByText('6 of 6 rules · Page 1 of 1',{exact:true}).waitFor();
 assert.equal(await button('Edit rule 3').isEnabled(),false);assert.equal(await button('Delete rule 3').isEnabled(),false);assert.equal(await button('Edit rule 5').isEnabled(),false);
 await page.getByText(fixture.authoritativeRows[3].destinationPort,{exact:true}).waitFor();
 await button('Edit rule 6').click();await modal().getByLabel('First port',{exact:true}).waitFor();assert.equal(await modal().getByLabel('First port',{exact:true}).inputValue(),'20000');await cancel();
 await open();await advanced().click();await source().waitFor();
 for(const bad of ['ssh','1.2','1,,2','20:10','0','65536','1:4,3:5','3,3',Array.from({length:16},(_,i)=>i+100).join(',')]){
   await source().fill(bad);await dest().fill('18080');await previewDisabled();
 }
 await source().fill('3000, 1001:1002');await dest().fill('');await previewDisabled();
 await dest().fill('19000:19002,18080,18080');await previewDisabled();
 assert.equal(posts.length,0);await dest().fill('19000:19002,18080');await modal().getByLabel('Source IP/CIDR').fill('192.0.2.0/24');
 await preview();assert.deepEqual(draft.after.sourcePorts,[[1001,1002],[3000,3000]]);assert.deepEqual(draft.after.destinationPorts,[[18080,18080],[19000,19002]]);
 await modal().getByText(/After: allow TCP.*Source ports 1001:1002,3000.*Destination ports 18080,19000:19002/).waitFor();await apply();
 await page.getByText(/Add rule.*Source ports 1001:1002,3000.*Destination ports 18080,19000:19002/).waitFor();await rollback();await page.getByText('6 of 6 rules · Page 1 of 1',{exact:true}).waitFor();
 await open();await advanced().click();await source().fill('');await dest().fill('18080:18082');await preview();assert.equal(draft.after.sourcePorts,undefined);assert.deepEqual([draft.after.portStart,draft.after.portEnd],[18080,18082]);await cancel();
 await open();await advanced().click();await source().fill('20000');await dest().fill('18080,18082');await proto().selectOption('any');assert.equal(await source().count(),0);await previewDisabled();await modal().getByLabel('Destination port',{exact:true}).fill('18080');await preview();assert.equal(draft.after.sourcePorts,undefined);assert.deepEqual([draft.after.portStart,draft.after.portEnd],[18080,18080]);await cancel();
 await button('Edit rule 2').click();await source().waitFor();assert.equal(await source().inputValue(),'1001:1002,3000');assert.equal(await dest().inputValue(),'18080,19000:19002');await source().fill('3334,3335:3336');
 badPreview=true;await button('Preview change').click();await modal().getByText('Host rule preview could not be verified.',{exact:false}).waitFor();assert.equal(await button('Apply with rollback').count(),0);badPreview=false;await preview();await apply();await rollback();
 await button('Disable rule 2').click();await preview();await apply();await page.getByText(/Disable rule · order #2.*Source ports 1001:1002,3000.*Destination ports 18080,19000:19002/).waitFor();
 await page.reload();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await button('Firewall').click();await page.getByText(/Disable rule · order #2.*Source ports 1001:1002,3000/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);await confirm();
 await page.getByLabel('Rule state',{exact:true}).selectOption('disabled');await button('Enable rule 2').click();await preview();await apply();await page.getByText(/Enable rule · order #2.*Source ports 1001:1002,3000/).waitFor();await rollback();
 await page.getByLabel('Rule state',{exact:true}).selectOption('disabled');await button('Enable rule 2').click();await preview();await apply();await confirm();
 for(const next of [fixture.mismatch,p0.qualified,undefined]){await refresh(next);assert.equal(await button('Edit rule 2').isEnabled(),false);await open();assert.equal(await advanced().count(),0);await cancel();}
 await refresh(fixture.qualified);await page.setViewportSize({width:320,height:700});await open();await advanced().click();await source().waitFor();assert.equal(await modal().evaluate(e=>{const r=e.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth+1&&r.top>=0&&r.bottom<=innerHeight+1;}),true);
 await page.keyboard.press('Escape');await modal().waitFor({state:'hidden'});assert.equal(await button('Add rule').evaluate(e=>e===document.activeElement),true);
 await open();await advanced().click();await source().fill('20000');await dest().fill('18080,18082');auth=false;await button('Preview change').click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();assert.equal(await modal().count(),0);
 assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,5);assert.equal(posts.filter(p=>p.path.endsWith('/rollback')).length,3);assert.equal(posts.filter(p=>p.path.endsWith('/confirm')).length,2);
 console.log('PASS actual Chromium P1 exact #71 discovery/row fixture: numeric units, invalid input no preview, canonical source/destination lists/ranges, legacy single interval, Any reset, typed exact preview and mismatch refusal, rollback, disable/re-enable reload lifecycle, version gate, mobile/focus and expired session no replay');
}finally{await browser.close();await new Promise(r=>server.close(r));}
