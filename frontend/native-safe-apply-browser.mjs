// Actual installed native API + production Angular GUI, via test-only private Multipass guest relay.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {observePreviews,observePreviewClick} from './preview-observation.mjs';
const expectedUfwVersion=process.env.WF_EXPECT_UFW_VERSION??'0.36.2-6';
assert.ok(['0.36.2-6','0.36.1-4ubuntu0.1'].includes(expectedUfwVersion),'Exact qualified guest UFW version required');
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid');
const ip=process.env.WF_NATIVE_GUEST_IP??'';
const privateIp=isIP(ip)===4 && (/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip));
assert.ok(process.env.GITHUB_ACTIONS==='true'&&privateIp&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native GitHub Actions guest only.');
const pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD;
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
// Pin only this ephemeral guest certificate (verified separately via curl CA); no blanket TLS bypass.
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
let page;
try {
 const context=await browser.newContext({viewport:{width:1280,height:800}});
 page=await context.newPage();await observePreviews(page);
 page.on('pageerror',e=>console.error('native UI exception:',e.message));
 page.on('requestfailed',r=>console.error('native request failure:',new URL(r.url()).pathname,r.failure()?.errorText));
 page.on('response',r=>console.log('native response:',new URL(r.url()).pathname,r.status()));
 await page.goto(url.href);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await page.locator('#loginName').fill('wf-browser-admin');await page.locator('#loginPassword').fill(password);
 await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 // Read the real installed endpoint only after the actual rendered table is ready.
 // The UI can cancel superseded reads; CDP may report their headers yet lose the body.
 // This independent GET never replays a mutation and retains exact response assertions.
 const readHost=async(path)=>await page.evaluate(async(path)=>{
   for(const delay of [0,300,700]){
     if(delay)await new Promise(r=>setTimeout(r,delay));
     const response=await fetch(path,{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(5000)});
     const body=await response.json();
     if(response.status===200)return body;
     if(response.status!==409||body.error!=='Another firewall request is in progress.')throw new Error('Unexpected authoritative read '+path+' '+response.status);
   }
   throw new Error('Read-only contention exhausted '+path);
 },path);
 const readRules=()=>readHost('/api/host/firewall/rules');
 const readPending=async()=>{const p=await readHost('/api/host/firewall/changes/pending');assert.equal(p.pending,true);assert.equal(p.actor,'wf-browser-admin');assert.match(p.changeId,/^[0-9a-f]{48}$/);return p;};
 // The app-issued POST must be observed only once. Capture its exact response in
 // the browser before CDP discards the body; still assert the rendered preview,
 // the real authoritative pending GET, and the final exact host/audit state.
 const previewPlan=async(button)=>{const observed=await observePreviewClick(page,button);
   assert.equal(observed.request.operation,'create');assert.equal(observed.request.index,null);
   const plan=observed.response;assert.equal(plan.operation,'create');assert.match(plan.changeId,/^[0-9a-f]{48}$/);
   assert.equal(plan.rollbackSeconds,90);assert.equal(plan.expiresIn,120);assert.equal(plan.before,null);
   assert.equal(plan.after.family,observed.request.rule.family);assert.equal(plan.after.action,observed.request.rule.action);
   assert.equal(plan.after.protocol,observed.request.rule.protocol);assert.deepEqual(plan.after,observed.request.rule,'exact canonical rule received for the actual POST');
   assert.deepEqual(plan.desiredTransition,{before:'absent',after:'active'});return plan;};
 await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByRole('heading',{name:'Firewall Safe Apply'}).waitFor();
 await page.getByRole('button',{name:'Add rule',exact:true}).waitFor();
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
 const discovered=await readRules();
 const rolledBackIds=[];
 const allMutations=[];const trackAll=r=>{if(r.method()==='POST'&&new URL(r.url()).pathname.includes('/changes/'))allMutations.push(new URL(r.url()).pathname.split('/').at(-1));};page.on('request',trackAll);
 await page.getByRole('button',{name:'Add rule'}).click();await page.getByLabel('First port',{exact:true}).fill('18090');await page.getByLabel('Last port',{exact:true}).fill('18090');
 const initialPlan=await previewPlan(page.getByRole('button',{name:'Preview change',exact:true}));const apply=page.getByRole('button',{name:'Apply with rollback'});await apply.waitFor();assert.equal(await apply.isEnabled(),false);
 await page.getByText('After: allow TCP IPv4 0.0.0.0/0 → 0.0.0.0/0 port 18090',{exact:true}).waitFor();
 const firstApply=page.waitForResponse(r=>new URL(r.url()).pathname.endsWith('/changes/apply')&&r.status()===200,{timeout:15000});
 await page.getByLabel(/understand the risks/).check();await apply.click();await page.getByText(/Confirmation pending/).waitFor();
 await firstApply;const initialApplied=await readPending();assert.equal(initialApplied.changeId,initialPlan.changeId);assert.deepEqual(initialApplied.resultRule,initialPlan.after);assert.notDeepEqual(initialApplied.before,initialApplied.after);rolledBackIds.push(initialApplied.changeId);
 assert.equal(await page.getByRole('button',{name:'Confirm change'}).isEnabled(),false);
 // Close only the modal (never commit/rollback), then navigate to test host-side pending restoration.
 await page.getByRole('button',{name:'Close review',exact:true}).click();await page.getByRole('button',{name:'Review pending change',exact:true}).waitFor();
 await page.getByRole('button',{name:'Overview',exact:true}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByText(/Confirmation pending/).waitFor();
 await page.getByRole('button',{name:'Roll back now'}).click();await page.getByRole('button',{name:'Add rule'}).waitFor();await page.getByText('Raw UFW diagnostic (read-only)').click();
 await page.locator('.rule-list').getByText(/18090\/tcp/).waitFor({state:'hidden'});
 // P0 native integration acceptance only when the exact #65 agent capability is present.
 // The combined next candidate must set WF_EXPECT_P0=1 so absence cannot silently skip.
 if(process.env.WF_EXPECT_P0==='1')assert.equal(discovered.ruleCapabilities?.expandedAvailable,true,'Expected exact P0 qualified backend');
 if(discovered.ruleCapabilities?.expandedAvailable===true){
   assert.equal(discovered.ruleCapabilities.observedUfwVersion,expectedUfwVersion);
   assert.equal(discovered.ruleCapabilities.protocols.find(p=>p.protocol==='vrrp')?.available,expectedUfwVersion==='0.36.2-6');
   for(const protocol of ['any','gre']){
     const dialog=page.getByRole('dialog',{name:'Add rule',exact:true});
     await page.getByRole('button',{name:'Add rule',exact:true}).click();
     // The lazy editor must actually render before asserting either presence or absence.
     await dialog.waitFor({state:'visible'});
     const protocolSelect=dialog.getByLabel('Protocol',{exact:true});
     await protocolSelect.waitFor({state:'visible'});
     await protocolSelect.locator('option[value="gre"]').waitFor({state:'attached'});
     const renderedProtocols=await protocolSelect.locator('option').evaluateAll(options=>options.map(option=>option.value));
     const expectedProtocols=discovered.ruleCapabilities.protocols.filter(p=>p.available&&p.families.includes(4)).map(p=>p.protocol);
     assert.deepEqual(renderedProtocols,expectedProtocols,'Rendered expanded IPv4 protocol options match authoritative capability');
     assert.equal(await protocolSelect.locator('option[value="vrrp"]').count(),expectedUfwVersion==='0.36.2-6'?1:0);
     await dialog.getByLabel('Protocol',{exact:true}).selectOption(protocol);
     await dialog.getByLabel('Source IP/CIDR').fill('192.0.2.0/24');
     await dialog.getByLabel('Destination IP/CIDR').fill('198.51.100.0/24');
     if(protocol==='any'){
       assert.equal(await dialog.getByLabel('Last port',{exact:true}).count(),0);
       await dialog.getByLabel('Destination port',{exact:true}).fill('18100');
     }else assert.equal(await dialog.locator('input[type=number]').count(),0);
     const plan=await previewPlan(dialog.getByRole('button',{name:'Preview change',exact:true}));
     const applyP0=page.getByRole('button',{name:'Apply with rollback',exact:true});await applyP0.waitFor();assert.equal(await applyP0.isEnabled(),false);
     assert.equal(plan.after.protocol,protocol);assert.equal(plan.after.family,4);
     assert.deepEqual([plan.after.portStart,plan.after.portEnd],protocol==='any'?[18100,18100]:[null,null]);
     await dialog.getByText('After: allow '+(protocol==='any'?'Any (TCP + UDP)':'GRE')+' IPv4 192.0.2.0/24 → 198.51.100.0/24'+(protocol==='any'?' port 18100':' · No port selector'),{exact:true}).waitFor();
     const applying=page.waitForResponse(r=>new URL(r.url()).pathname.endsWith('/changes/apply')&&r.status()===200,{timeout:15000});
     await page.getByLabel(/understand the risks/).check();await applyP0.click();
     await page.getByText(/Confirmation pending/).waitFor();
     await applying;const applied=await readPending();assert.equal(applied.changeId,plan.changeId);assert.deepEqual(applied.resultRule,plan.after);assert.notDeepEqual(applied.before,applied.after);rolledBackIds.push(applied.changeId);
     assert.equal(await page.getByRole('button',{name:'Confirm change',exact:true}).isEnabled(),false);
     await page.getByRole('button',{name:'Roll back now',exact:true}).click();
     await page.getByRole('button',{name:'Add rule',exact:true}).waitFor();
     await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
     const restored=await readRules();assert.equal(restored.snapshot,discovered.snapshot,'Exact original state restored');
   }
   console.log('PASS actual installed native browser P0 Any single destination and portless GRE exact preview, apply and rollback');
 }else console.log('P0 backend not present in this standalone 0.3.5-derived UI validation; P0 native browser qualification deferred');
 // P1 native acceptance is mandatory only for the paired #71 backend candidate.
 if(process.env.WF_EXPECT_P1==='1')assert.equal(discovered.ruleCapabilities?.portSelectors?.available,true,'Expected exact P1 bounded port selectors');
 if(discovered.ruleCapabilities?.portSelectors?.available===true){
   assert.equal(discovered.ruleCapabilities.observedUfwVersion,expectedUfwVersion);
   const dialog=page.getByRole('dialog',{name:'Add rule',exact:true});
   await page.getByRole('button',{name:'Add rule',exact:true}).click();
   await dialog.getByLabel('Protocol',{exact:true}).selectOption('tcp');
   await dialog.getByLabel('Source IP/CIDR').fill('192.0.2.0/24');
   await dialog.getByLabel('Destination IP/CIDR').fill('198.51.100.0/24');
   await dialog.getByRole('button',{name:'Use source and destination port lists',exact:true}).click();
   await dialog.getByLabel('Source ports (optional)',{exact:true}).fill('28010,28000:28002');
   await dialog.getByLabel('Destination ports',{exact:true}).fill('18510,18500:18502');
   const plan=await previewPlan(dialog.getByRole('button',{name:'Preview change',exact:true}));
   const applyP1=page.getByRole('button',{name:'Apply with rollback',exact:true});await applyP1.waitFor();assert.equal(await applyP1.isEnabled(),false);
   assert.deepEqual(plan.after.sourcePorts,[[28000,28002],[28010,28010]]);
   assert.deepEqual(plan.after.destinationPorts,[[18500,18502],[18510,18510]]);
   assert.deepEqual([plan.after.portStart,plan.after.portEnd],[null,null]);
   await dialog.getByText('After: allow TCP IPv4 192.0.2.0/24 → 198.51.100.0/24 · Source ports 28000:28002,28010 · Destination ports 18500:18502,18510',{exact:true}).waitFor();
   const applying=page.waitForResponse(r=>new URL(r.url()).pathname.endsWith('/changes/apply')&&r.status()===200,{timeout:15000});
   await page.getByLabel(/understand the risks/).check();await applyP1.click();
   await page.getByText(/Confirmation pending/).waitFor();
   await applying;const applied=await readPending();assert.equal(applied.changeId,plan.changeId);
   assert.deepEqual(applied.resultRule,plan.after);assert.notDeepEqual(applied.before,applied.after);rolledBackIds.push(applied.changeId);
   await page.getByText(/Source ports 28000:28002,28010.*Destination ports 18500:18502,18510/).waitFor();
   assert.equal(await page.getByRole('button',{name:'Confirm change',exact:true}).isEnabled(),false);
   await page.getByRole('button',{name:'Roll back now',exact:true}).click();
   await page.getByRole('button',{name:'Add rule',exact:true}).waitFor();
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
   const restored=await readRules();assert.equal(restored.snapshot,discovered.snapshot,'Exact original state restored');
   console.log('PASS actual installed native browser P1 source/destination typed list and range, exact preview and apply, exact rollback');
 }else console.log('P1 backend not present in this standalone 0.3.6-derived UI validation; P1 native browser qualification deferred');
 // P2A actual installed gate must be explicitly required by the integrated candidate.
 const scopes=discovered.ruleCapabilities?.directionSelectors;
 if(process.env.WF_EXPECT_P2A==='1')assert.equal(scopes?.available,true,'Expected exact P2A host direction/interface backend');
 if(scopes?.available===true){
   assert.deepEqual(scopes.directions,['in','out']);assert.equal(scopes.routeAvailable,false);assert.equal(scopes.outboundRequiresBothPorts,true);
   assert.equal(scopes.interfaceAvailable,true,'Native disposable kernel must provide interface discovery');
   const iface=scopes.interfaces[0];assert.ok(iface&&iface.index>0&&iface.name!=='lo');
   const dialog=page.getByRole('dialog',{name:'Add rule',exact:true});
   const mutations=[];const track=r=>{if(r.method()==='POST'&&new URL(r.url()).pathname.includes('/changes/'))mutations.push(r.postDataJSON());};page.on('request',track);
   // Incoming named interface, then outgoing with both explicit selectors; both are provisional and rolled back.
   for(const direction of ['in','out']){
     await page.getByRole('button',{name:'Add rule',exact:true}).click();
     await dialog.getByLabel('Direction',{exact:true}).selectOption(direction);
     await dialog.getByLabel('Network interface',{exact:true}).selectOption({label:iface.name+' (#'+iface.index+')'});
     await dialog.getByLabel('Source IP/CIDR').fill('192.0.2.0/24');await dialog.getByLabel('Destination IP/CIDR').fill('198.51.100.0/24');
     await dialog.getByLabel('Action',{exact:true}).selectOption('deny');
     if(direction==='out'){
       assert.deepEqual(await dialog.getByLabel('Protocol',{exact:true}).locator('option').evaluateAll(o=>o.map(x=>x.value)),['tcp','udp']);
       await dialog.getByLabel('Source ports (required)',{exact:true}).fill('28120:28122');await dialog.getByLabel('Destination ports',{exact:true}).fill('18620,18622');
     }else{
       await dialog.getByLabel('First port',{exact:true}).fill('18619');await dialog.getByLabel('Last port',{exact:true}).fill('18619');
     }
     const plan=await previewPlan(dialog.getByRole('button',{name:'Preview change',exact:true}));
     const applyP2=dialog.getByRole('button',{name:'Apply with rollback',exact:true});await applyP2.waitFor();assert.equal(await applyP2.isEnabled(),false);
     assert.equal(plan.after.direction,direction);assert.equal(plan.after.interface,iface.name);assert.deepEqual(plan.interfaceBindings,{[iface.name]:iface.index});
     if(direction==='out'){assert.deepEqual(plan.after.sourcePorts,[[28120,28122]]);assert.deepEqual(plan.after.destinationPorts,[[18620,18620],[18622,18622]]);}
     await dialog.getByText('After: deny TCP IPv4 192.0.2.0/24 → 198.51.100.0/24'+(direction==='out'?' · Source ports 28120:28122 · Destination ports 18620,18622 · Outgoing':' port 18619 · Incoming')+' on '+iface.name,{exact:true}).waitFor();
     await dialog.getByText('Interface '+iface.name+' (#'+iface.index+')',{exact:false}).first().waitFor();
     const applying=page.waitForResponse(r=>new URL(r.url()).pathname.endsWith('/changes/apply')&&r.status()===200,{timeout:15000});
     await dialog.getByLabel(/understand the risks/).check();await applyP2.click();await page.getByText(/Confirmation pending/).waitFor();
     await applying;const applied=await readPending();assert.equal(applied.changeId,plan.changeId);
     assert.deepEqual(applied.resultRule,plan.after);assert.deepEqual(applied.interfaceBindings,plan.interfaceBindings);assert.notDeepEqual(applied.before,applied.after);rolledBackIds.push(applied.changeId);
     assert.equal(await page.getByRole('button',{name:'Confirm change',exact:true}).isEnabled(),false);
     await page.getByRole('button',{name:'Roll back now',exact:true}).click();
     await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
     assert.equal((await readRules()).snapshot,discovered.snapshot,'Exact original state restored after P2A '+direction);
   }
   page.off('request',track);assert.equal(mutations.length,6,'Exactly preview/apply/rollback for each scoped rule');
   console.log('PASS actual installed native browser P2A discovered interface, inbound/outbound exact typing, preview binding/apply and exact rollback');
 }else console.log('P2A backend absent in standalone UI; installed-native P2A deferred');
 page.off('request',trackAll);assert.deepEqual(allMutations,rolledBackIds.flatMap(()=>['preview','apply','rollback']),'Exactly one preview/apply/rollback per actual tested changeset');
 await page.getByRole('button',{name:'Activity',exact:true}).click();
 await page.getByRole('heading',{name:'Persistent firewall audit'}).waitFor();
 assert.equal(new Set(rolledBackIds).size,rolledBackIds.length);
 for(const changeId of rolledBackIds){
   assert.match(changeId,/^[0-9a-f]{48}$/);
   const exactAudit=page.getByRole('row').filter({has:page.getByRole('cell',{name:changeId,exact:true})}).filter({has:page.getByRole('cell',{name:'wf-browser-admin',exact:true})}).filter({has:page.getByRole('cell',{name:'rolled-back',exact:true})});
   await exactAudit.waitFor();assert.equal(await exactAudit.count(),1);
 }
 await page.getByRole('button',{name:'Services',exact:true}).click();
 await page.getByRole('heading',{name:'Ubuntu services'}).waitFor();
 await page.getByRole('row').filter({hasText:'wallforge-api.service'}).waitFor();
 await page.getByRole('row').filter({hasText:'openssh-server'}).waitFor();
 await page.getByRole('row').filter({hasText:'openssh-server'}).getByRole('button',{name:'Logs: ssh.service'}).click();
 await page.getByRole('dialog',{name:'Recent journal: ssh.service'}).waitFor();
 await page.getByRole('dialog').locator('.journal-entry').first().or(page.getByRole('dialog').getByText('No journal entries reported for this unit.',{exact:true})).waitFor();
 await page.getByRole('dialog').getByRole('button',{name:'Close',exact:true}).click();
 console.log('PASS actual installed service inventory, package catalogue and journal UI');
 const meta=await page.evaluate(async()=>{const r=await fetch('/api/auth/me');return {status:r.status,body:await r.json()};});
 assert.equal(meta.status,200);assert.ok(Date.parse(meta.body.expiresAtUtc)-Date.parse(meta.body.serverTimeUtc)<=20*60*1000);assert.equal(Date.parse(meta.body.absoluteExpiresAtUtc)-Date.parse(meta.body.issuedAtUtc),8*60*60*1000);
 await page.locator('.account-expiry').filter({hasText:'Expires in'}).waitFor();
 const second=await context.newPage();await second.goto(url.href);await second.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await second.getByRole('heading',{name:'Secure sign in'}).waitFor({timeout:18000});
 await second.close();console.log('PASS actual installed idle/absolute session metadata and cross-tab automatic sign out');
 console.log('PASS actual installed native production browser login, preview, apply, pending recovery and explicit rollback');
 await page.close();
} catch(error) {
 console.error('Native UI diagnosis:',page?.url(),(await page?.locator('body').evaluate(body=>{const clone=body.cloneNode(true);clone.querySelectorAll('.journal-dialog').forEach(x=>x.remove());return clone.textContent;}).catch(()=>'unavailable'))?.replaceAll(password,'[redacted]').slice(0,2000));
 throw error;
} finally {await browser.close();}
