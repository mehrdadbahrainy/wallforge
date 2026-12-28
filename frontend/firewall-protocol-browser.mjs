// Actual Chromium against a fixture generated from the exact #65 agent capability function.
// No host changes; native installed acceptance is separate.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {ruleSnapshot} from './firewall-fixture.mjs';
const contracts=JSON.parse(await readFile('protocol-capability-fixture.json','utf8')),root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{try{const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+'/'))throw Error('outside');const f=p===root?resolve(root,'index.html'):p,body=await readFile(f);res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(body);}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:820}});
 let auth=false,session,cap=contracts.qualified,rev=1,posts=[],draft=null,pending=null,rejectOverlap=false,badPreview=false;
 const portless=(p)=>['ipv6','esp','ah','igmp','gre','vrrp'].includes(p);
 const baseline=contracts.authoritativeRows,typed=baseline[1];
 const snapshot=()=>({...ruleSnapshot(baseline.map(r=>({...r,manageable:r===typed&&cap?.expandedAvailable!==true?false:r.manageable,reason:r===typed&&cap?.expandedAvailable!==true?'Expanded protocol not qualified for installed UFW version.':r.reason})),rev),...(cap===undefined?{}:{ruleCapabilities:cap})});
 const raw=contracts.raw;
 await page.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname, method=route.request().method(),reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture',instance:auth?session.instance:null});if(path.endsWith('/login')){auth=true;session=fixtureSession('fixture','admin','native');return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/rules'))return reply(200,snapshot());if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:raw,error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/pending'))return reply(200,pending??{pending:false});if(path.includes('/changes/')){
    assert.equal(method,'POST');assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture');const body=route.request().postDataJSON();posts.push({path,body});
    if(path.endsWith('/preview')){
      const r=body.rule;
      if(rejectOverlap)return reply(409,{error:'Overlapping rule; use local console.'});
      if(r){const def=cap?.protocols?.find(p=>p.protocol===r.protocol);assert.ok(r.protocol==='tcp'||r.protocol==='udp'||def?.available&&def.families.includes(r.family));if(portless(r.protocol))assert.deepEqual([r.portStart,r.portEnd],[null,null]);else if(r.protocol==='any')assert.equal(r.portStart,r.portEnd);}
      draft={changeId:'a'.repeat(48),operation:body.operation,selectedRule:body.operation==='update'?typed.rule:null,before:null,after:r,expiresIn:120,rollbackSeconds:90,protectedPorts:[22,5443],warning:'Verify connection.'};
      return reply(200,badPreview?{...draft,after:{...r,portEnd:r.portEnd===null?5:r.portEnd+1}}:draft);
    }
    assert.equal(body.changeId,draft.changeId);
    if(path.endsWith('/apply')){pending={pending:true,operation:draft.operation,resultRule:draft.after,actor:'fixture',changeId:draft.changeId,deadlineUtc:Date.now()/1000+90,protectedPorts:[22,5443],before:raw,after:[...raw,'P0 temporary rule']};return reply(200,pending);}
    if(path.endsWith('/rollback')){pending=null;return reply(200,{pending:false});}
    throw Error('Unexpected mutation');
  }return reply(404,{});
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const modal=page.getByRole('dialog'),proto=()=>modal.getByLabel('Protocol',{exact:true}),family=()=>modal.getByLabel('IP version',{exact:true});
 const options=()=>proto().locator('option').evaluateAll(nodes=>nodes.map(n=>n.value));
 const open=async()=>{await button('Add rule').click();await proto().waitFor();assert.equal(await modal.evaluate(e=>e.matches(':modal')),true);};
 const cancel=async()=>{await button('Cancel editing').click();await modal.waitFor({state:'hidden'});};
 const refresh=async(next)=>{cap=next;rev++;const reply=page.waitForResponse(r=>r.url().endsWith('/firewall/rules')&&r.status()===200);await button('Refresh rules').click();await reply;await page.waitForFunction(qualified=>{const edit=document.querySelector('[aria-label="Edit rule 2"]'),add=Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='Add rule');return edit&&add&&!add.disabled&&edit.disabled!==qualified;},next?.expandedAvailable===true);};
 await page.goto('http://127.0.0.1:'+server.address().port);await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture');await button('Sign in').click();await button('Firewall').click();
 await page.getByText('Any IP protocol',{exact:true}).waitFor();assert.equal(await button('Edit rule 3').isEnabled(),false);assert.equal(await button('Edit rule 4').isEnabled(),false);assert.equal(await page.getByText('N/A',{exact:true}).count(),2);
 await open();assert.deepEqual(await options(),['tcp','udp','any','ipv6','esp','ah','igmp','gre','vrrp']);
 await modal.getByLabel('First port',{exact:true}).fill('18080');await modal.getByLabel('Last port',{exact:true}).fill('18081');
 await proto().selectOption('any');assert.equal(await modal.getByLabel('First port',{exact:true}).count(),0);assert.equal(await modal.getByLabel('Last port',{exact:true}).count(),0);
 assert.equal(await modal.getByLabel('Destination port',{exact:true}).inputValue(),'');assert.equal(await button('Preview change').isEnabled(),false);
 await modal.getByLabel('Destination port',{exact:true}).fill('18080');await button('Preview change').click();await modal.getByText(/After: allow Any \(TCP \+ UDP\).*port 18080/).waitFor();
 assert.deepEqual([draft.after.portStart,draft.after.portEnd],[18080,18080]);assert.equal(await button('Apply with rollback').isEnabled(),false);
 await modal.getByLabel(/understand the risks/).check();await button('Apply with rollback').click();await page.getByText(/Confirmation pending/).waitFor();await button('Roll back now').click();await button('Add rule').waitFor();
 await open();await proto().selectOption('igmp');assert.equal(await modal.locator('input[type=number]').count(),0);
 await family().selectOption({label:'IPv6'});assert.deepEqual(await options(),['tcp','udp','any','esp','ah','gre','vrrp']);assert.equal(await proto().inputValue(),'tcp');assert.equal(await button('Preview change').isEnabled(),false);
 await proto().selectOption('gre');assert.equal(await modal.locator('input[type=number]').count(),0);await modal.getByLabel('Source IP/CIDR').fill('2001:db8::/64');
 await button('Preview change').click();await modal.getByText(/After: allow GRE IPv6.*No port selector/).waitFor();assert.deepEqual([draft.after.family,draft.after.portStart,draft.after.portEnd],[6,null,null]);
 await proto().selectOption('esp');assert.equal(await button('Apply with rollback').count(),0);await cancel();
 await button('Edit rule 2').click();await proto().waitFor();assert.equal(await proto().inputValue(),'esp');assert.equal(await modal.locator('input[type=number]').count(),0);
 rejectOverlap=true;await button('Preview change').click();await modal.waitFor({state:'hidden'});await page.getByText('Overlapping rule; use local console.').waitFor();assert.equal(await button('Apply with rollback').count(),0);rejectOverlap=false;
 await open();await proto().selectOption('ipv6');assert.equal(await proto().locator('option:checked').innerText(),'IPv6 encapsulation (IP protocol 41)');badPreview=true;await button('Preview change').click();await modal.getByText('Host rule preview could not be verified.',{exact:false}).waitFor();assert.equal(await button('Apply with rollback').count(),0);badPreview=false;await cancel();
 for(const next of [contracts.mismatch,contracts.missingVersion,undefined]){await refresh(next);assert.equal(await button('Edit rule 2').isEnabled(),false);await open();assert.deepEqual(await options(),['tcp','udp']);await cancel();}
 await refresh(contracts.qualified);await page.setViewportSize({width:320,height:700});await open();await proto().selectOption('esp');assert.equal(await modal.evaluate(e=>{const r=e.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth+1&&r.top>=0&&r.bottom<=innerHeight+1;}),true);
 await page.keyboard.press('Escape');await modal.waitFor({state:'hidden'});assert.equal(await button('Add rule').evaluate(e=>e===document.activeElement),true);
 await open();auth=false;await button('Preview change').click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();assert.equal(await modal.count(),0);assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,1);assert.equal(posts.filter(p=>p.path.endsWith('/rollback')).length,1);
 console.log('PASS actual Chromium P0 exact #65 discovery fixture: supported family/options, Any single/no range, null portless, typed protected/unknown/mismatch read-only, exact preview and rollback, overlap/malformed preview, mobile focus, session expiry/no replay');
}finally{await browser.close();await new Promise(r=>server.close(r));}
