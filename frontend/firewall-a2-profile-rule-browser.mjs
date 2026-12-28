import {observePreviews,observePreviewClick} from './preview-observation.mjs';
import {observeA2,observeA2Click} from './native-a2-observation.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile,readdir} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';

const f=JSON.parse(await readFile('a2-integrated-profile-rule-fixture.json','utf8')),root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{try{
 const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+sep))throw Error('outside');
 const file=p===root?resolve(root,'index.html'):p;res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});res.end(await readFile(file));
}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:840}}),errors=[];page.on('pageerror',e=>errors.push(e.message));await observePreviews(page);await observeA2(page);
 let auth=false,role='admin',session,data=f.unqualified,catalogue=f.catalogue,caseName='create',plan,pending,bad='',posts=[],reads=0,catalogueError='';
 const strip=r=>{if(!r)return r;const {applicationProfile,profileDefinitionSha256,profileSourceSha256,...ordinary}=r;return ordinary;};
 const altered=p=>bad==='strip'||bad==='stripApply'?{...p,selectedRule:strip(p.selectedRule),resultRule:strip(p.resultRule)}:bad==='differentId'?{...p,changeId:'f'.repeat(48),selectedRule:strip(p.selectedRule),resultRule:strip(p.resultRule)}:bad==='missingOp'?{...p,operation:undefined}:bad==='protectedPending'?{...p,protectedPorts:[22,5443]}:p;
 await page.route('**/api/**',async route=>{
  const req=route.request(),u=new URL(req.url()),path=u.pathname,reply=(status,body)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
  if(path.endsWith('/csrf'))return reply(200,{token:auth?'bound':'anonymous',instance:auth?session.instance:null});
  if(path.endsWith('/login')){auth=true;session=fixtureSession('alice',role,'native');return reply(200,session);}
  if(path.endsWith('/logout')){auth=false;return route.fulfill({status:204});}
  if(!auth)return reply(401,{});if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));
  if(path.endsWith('/renew'))return reply(200,session=renewFixtureSession(session));
  if(path.endsWith('/firewall/application-profiles')){assert.equal(role,'admin');assert.equal(req.method(),'GET');assert.equal(u.search,'');assert.equal(req.postData(),null);reads++;if(catalogueError==='malformed')return route.fulfill({status:200,contentType:'application/json',body:'{'});if(catalogueError==='overflow')return route.fulfill({status:200,contentType:'application/json',body:' '.repeat(400001)});if(catalogueError==='busy')return reply(409,{error:'Another firewall request is in progress.'});return reply(200,catalogue);}
  if(path.endsWith('/firewall/rules'))return reply(200,data);
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:data.rules.filter(r=>r.enabled).map(r=>r.raw??'[ '+r.position+'] '+r.destinationPort+' ALLOW IN Anywhere'),error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/pending'))return reply(200,pending?altered(pending):{pending:false});
  if(!path.includes('/changes/')&&req.method()==='GET')return reply(404,{});assert.ok(path.includes('/changes/'),path);assert.equal(req.method(),'POST');assert.equal(req.headers()['x-wallforge-csrf'],'bound');assert.equal(role,'admin');
  const body=req.postDataJSON();posts.push({path,body});
  if(path.endsWith('/preview')){
   const x=f[caseName];assert.deepEqual(body,x.body);plan=x.preview;
   if(bad==='digest')return reply(200,{...plan,after:{...plan.after,profileSourceSha256:'d'.repeat(64)}});
   if(bad==='network')return reply(200,{...plan,after:{...plan.after,source:plan.after.family===4?'198.18.9.9/32':'2001:db8:31::9/128'}});
   if(bad==='destination')return reply(200,{...plan,after:{...plan.after,destination:'198.18.9.9/32'}});
   if(bad==='protected')return reply(200,{...plan,protectedPorts:[22,5443]});
   if(bad==='strippedPreview')return reply(200,{...plan,after:strip(plan.after)});
   return reply(200,plan);
  }
  assert.equal(body.changeId,pending?.changeId??plan.changeId);
  if(path.endsWith('/apply')){
   pending={...f[caseName].pending,deadlineUtc:Date.now()/1000+90};
   if(bad==='lostApply'){bad='strip';return route.abort('failed');}
   return reply(200,altered(pending));
  }
  if(path.endsWith('/confirm')){data=f[caseName].after;pending=null;return reply(200,{pending:false});}
  if(path.endsWith('/rollback')){data=f[caseName].before;pending=null;return reply(200,{pending:false});}
  throw Error('Unexpected mutation');
 });
 const button=name=>page.getByRole('button',{name,exact:true}),modal=page.locator('dialog.firewall-dialog'),field=name=>modal.getByLabel(name,{exact:true});
 const ready=()=>page.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
 const login=async()=>{await page.locator('#loginName').fill('alice');await page.locator('#loginPassword').fill('fixture');await button('Sign in').click();await button('Firewall').click();};
 const openAdd=async()=>{await ready();await button('Add rule').click();await field('Source IP/CIDR').waitFor();};
 const cancel=async()=>{await button('Cancel editing').click();await modal.waitFor({state:'hidden'});};
 const refreshRules=async()=>{await button('Refresh rules').click();await ready();};
 const readProfiles=async()=>{const observed=await observeA2Click(page,'catalogue',modal.getByRole('button',{name:'Read eligible profiles',exact:true}));assert.deepEqual(observed.response,catalogue);await modal.getByText(/Verified catalogue:/).waitFor();};
 const choose=async(name)=>{await field('Installed profile').selectOption(name);await modal.getByText(/Protocol \/ destination port:/).waitFor();};
 const fill=async(r)=>{await field('Source IP/CIDR').fill(r.source);await field('Destination IP/CIDR').fill(r.destination);};
 const make=async(r)=>{await openAdd();await readProfiles();if(r.family===6)await field('IP version').selectOption({label:'IPv6'});await choose(r.applicationProfile);assert.equal(await button('Preview change').isEnabled(),false);await fill(r);};
 const preview=async()=>{const observed=await observePreviewClick(page,button('Preview change'));assert.deepEqual(observed.request,f[caseName].body);};
 const apply=async(del=false)=>{const a=button(del?'Delete with rollback':'Apply with rollback');await a.waitFor();assert.equal(await a.isEnabled(),false);await modal.getByLabel(/understand the risks/).check();const observed=await observeA2Click(page,'apply',a);assert.equal(observed.request.changeId,plan.changeId);assert.deepEqual(observed.response,altered(pending));await page.getByText(/Confirmation pending/).waitFor();};
 const confirm=async(del=false)=>{await modal.getByLabel(/verified external connectivity/).check();const expected=pending.changeId,observed=await observeA2Click(page,'confirm',button(del?'Confirm deletion':'Confirm change'));assert.equal(observed.request.changeId,expected);assert.deepEqual(observed.response,{pending:false});await ready();};
 const rollback=async()=>{const expected=pending.changeId,observed=await observeA2Click(page,'rollback',button('Roll back now'));assert.equal(observed.request.changeId,expected);assert.deepEqual(observed.response,{pending:false});await ready();};
 const rowAction=async(label,key)=>{caseName=key;await button(label).click();await button('Preview change').waitFor();assert.equal(await button('Preview change').isEnabled(),false);await readProfiles();await button('Preview change').waitFor();assert.equal(await button('Preview change').isEnabled(),true);};
 const refuse=async()=>{await modal.getByRole('alert').waitFor();assert.equal(await button('Apply with rollback').count(),0);};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await openAdd();await modal.getByText(/Application profile rule capability unavailable/).waitFor();assert.equal(reads,0);await cancel();
 data=f.initial;await refreshRules();await openAdd();catalogue=f.changed;await button('Read eligible profiles').click();await modal.getByText(/catalogue or firewall capability changed/).waitFor();assert.equal(await field('Installed profile').count(),0);
 catalogue=f.catalogue;
 const catalogueOffset=()=>page.evaluate(()=>window.__wfA2Observe.count('catalogue'));
 catalogueError='busy';const busy=await observeA2Click(page,'catalogue',button('Refresh eligible profiles'),409);assert.equal(busy.response.error,'Another firewall request is in progress.');await modal.getByRole('alert').waitFor();assert.equal(await field('Installed profile').count(),0);
 for(const [kind,event,classification] of [['malformed','eof','invalid-json'],['overflow','oversize','response-byte-limit']]){catalogueError=kind;const offset=await catalogueOffset(),beforeReads=reads;await button('Refresh eligible profiles').click();await page.waitForFunction(i=>window.__wfA2Observe.settled('catalogue',i),offset);const seen=await page.evaluate(i=>window.__wfA2Observe.take('catalogue',i),offset);assert.equal(seen.event,event);assert.equal(seen.classification,classification);assert.equal(seen.data,null);assert.ok(seen.bytes<=400000);assert.equal(await catalogueOffset(),offset+1);assert.equal(reads,beforeReads+1);await modal.getByRole('alert').waitFor();assert.equal(await field('Installed profile').count(),0);}
 catalogueError='';const freshCatalogue=await observeA2Click(page,'catalogue',button('Refresh eligible profiles'));assert.deepEqual(freshCatalogue.response,catalogue);await modal.getByText(/Verified catalogue:/).waitFor();console.log('PASS actual A2 original catalogue success/409/malformed/overflow, fresh manual result, zero implicit retry');
 assert.deepEqual(await field('Installed profile').locator('option').evaluateAll(o=>o.map(x=>x.value)),['','WF A2 Probe TCP','WF A2 Probe UDP']);
 await choose(f.tcp.applicationProfile);for(const width of [390,320]){await page.setViewportSize({width,height:700});assert.ok(await modal.evaluate(e=>e.scrollWidth<=e.clientWidth+2));assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));}await page.setViewportSize({width:1440,height:840});assert.equal(await field('Direction').count(),0);assert.equal(await field('Protocol').count(),0);assert.equal(await field('Per-rule logging').count(),0);assert.equal(await field('Comment (optional)').count(),0);
 assert.equal(await button('Preview change').isEnabled(),false);await field('Source IP/CIDR').fill('0.0.0.0/0');await field('Destination IP/CIDR').fill(f.tcp.destination);assert.equal(await button('Preview change').isEnabled(),false);await fill(f.tcp);
 for(const corrupt of ['digest','network','destination','protected','strippedPreview']){bad=corrupt;await preview();await refuse();}
 bad='';await preview();await modal.getByText(new RegExp(f.tcp.profileDefinitionSha256)).last().waitFor();
 // Non-authorizing boolean must persist before any profile mutation; transient write failure sends zero POST.
 const beforeDenied=posts.filter(p=>p.path.endsWith('/apply')).length;
 await page.evaluate(()=>{const write=Storage.prototype.setItem;Storage.prototype.setItem=function(k,v){if(k==='wf-recovery-only')throw Error('quota');return write.call(this,k,v);};});
 await modal.getByLabel(/understand the risks/).check();await button('Apply with rollback').click();await modal.getByText(/Recovery marker unavailable/).waitFor();assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,beforeDenied);
 await page.reload();await button('Firewall').click();await ready();await make(f.tcp);await preview();
 // Real lazy typed summary delay proves eager rollback remains usable and confirmation/ack cannot enable.
 let summaryFile;for(const name of await readdir(root)){if(name.endsWith('.js')&&(await readFile(resolve(root,name),'utf8')).includes('Rule provisionally removed. Verify connectivity')){summaryFile=name;break;}}
 assert.ok(summaryFile,'lazy review chunk not found');let releaseSummary,startedSummary;const summaryStarted=new Promise(r=>startedSummary=r);
 await page.route('**/'+summaryFile,async route=>{startedSummary();await new Promise(r=>releaseSummary=r);await route.continue();});
 await apply();await summaryStarted;assert.equal(await button('Confirm change').isEnabled(),false);assert.equal(await modal.getByLabel(/verified external connectivity/).isEnabled(),false);assert.equal(await button('Roll back now').isEnabled(),true);releaseSummary();await page.unroute('**/'+summaryFile);
 await modal.getByText(new RegExp('Native application profile '+f.tcp.applicationProfile)).last().waitFor();await confirm();
 await page.getByText('Native profile: WF A2 Probe TCP',{exact:true}).waitFor();assert.equal(await button('Disable UFW').isEnabled(),false);
 await page.getByLabel('Filter rules').fill('WF A2 Probe TCP');await page.getByText(/1 of 2 rules/).waitFor();await button('Clear filters').click();
 await button('Edit rule 2').click();await button('Preview change').waitFor();catalogue=f.changed;await button('Read eligible profiles').click();await modal.getByText(/catalogue or firewall capability changed/).waitFor();assert.equal(await button('Preview change').isEnabled(),false);await cancel();catalogue=f.catalogue;
 await rowAction('Edit rule 2','edit');await choose(f.udp.applicationProfile);await field('Action').selectOption('deny');
 bad='';await preview();await modal.getByText(new RegExp(f.udp.profileDefinitionSha256)).last().waitFor();bad='stripApply';await apply();await modal.getByText(/Pending scope could not be verified/).waitFor();
 const reread=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await reread).status(),200);assert.equal(await button('Confirm change').isEnabled(),false);
 await page.reload();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);bad='';await rollback();
 // Lost apply reply, stripped GET and reload: never replay or enable confirm.
 await rowAction('Edit rule 2','edit');await choose(f.udp.applicationProfile);await field('Action').selectOption('deny');await preview();bad='lostApply';const beforeLost=posts.filter(p=>p.path.endsWith('/apply')).length,lostOffset=await page.evaluate(()=>window.__wfA2Observe.count('apply'));
 await modal.getByLabel(/understand the risks/).check();await button('Apply with rollback').click();await page.getByRole('heading',{name:'Session verification required'}).waitFor();await page.waitForFunction(i=>window.__wfA2Observe.settled('apply',i),lostOffset);const lost=await page.evaluate(i=>window.__wfA2Observe.take('apply',i),lostOffset);assert.equal(lost.event,'fetch-rejection');assert.equal(lost.classification,'fetch-rejected');assert.equal(lost.data,null);assert.equal(await page.evaluate(()=>window.__wfA2Observe.count('apply')),lostOffset+1);await button('Retry session check').click();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);assert.equal(posts.filter(p=>p.path.endsWith('/apply')).length,beforeLost+1);await page.reload();await button('Firewall').click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);bad='';await rollback();
 for(const corrupt of ['differentId','missingOp','protectedPending']){
  await rowAction('Edit rule 2','edit');await choose(f.udp.applicationProfile);await field('Action').selectOption('deny');await preview();await apply();bad=corrupt;
  const rr=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await rr).status(),200);await modal.getByText(/Current pending status could not be verified/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
  bad='';const recovered=page.waitForResponse(r=>r.url().endsWith('/changes/pending'));await modal.getByRole('button',{name:'Check pending change',exact:true}).click();assert.equal((await recovered).status(),200);assert.equal(await button('Confirm change').isEnabled(),false);await rollback();
 }
 await rowAction('Disable rule 2','disable');await preview();await apply();await confirm();
 await rowAction('Enable rule 2','enable');await preview();await apply();await rollback();
 await rowAction('Discard disabled rule 2','discard');await preview();await apply();await rollback();
 await rowAction('Enable rule 2','restore');await preview();await apply();await confirm();
 await rowAction('Delete rule 2','delete');await preview();await apply(true);await rollback();
 caseName='create6';await make(f.v6);await preview();await apply();await rollback();
 data=f.mixed.disabledProfileActiveAnnotation;await refreshRules();await page.getByText('Logging: log · Comment: A2 fixture',{exact:true}).waitFor();assert.equal(await button('Enable rule 2').isEnabled(),false);assert.equal(await button('Discard disabled rule 2').isEnabled(),false);assert.equal(await button('Edit rule 3').isEnabled(),true);
 await openAdd();await modal.getByText(/Application profile rule capability unavailable/).waitFor();await cancel();
 data=f.mixed.activeRoute;await refreshRules();await page.getByText(/Routed \(FORWARD\) - eth0 to wf-other/).waitFor();await page.waitForFunction(()=>document.querySelector('[aria-label="Edit rule 2"]')?.disabled===false);assert.equal(await button('Edit rule 2').isEnabled(),true);await openAdd();await modal.getByText(/Application profile rule capability unavailable/).waitFor();await cancel();
 data=f.drift;await button('Refresh rules').click();await page.getByText(/Application profile definition or live preimage unqualified|Native application profile preimage unqualified/).last().waitFor();assert.equal(await button('Add rule').isEnabled(),false);assert.equal(await button('Edit rule 2').isEnabled(),false);
 data=f.opaque;await button('Refresh rules').click();await page.getByText('Unsupported or unverified UFW rule; use local console.',{exact:true}).waitFor();assert.equal(await button('Add rule').isEnabled(),false);assert.equal(await button('Edit rule 1').isEnabled(),false);assert.equal(await button('Disable UFW').isEnabled(),false);
 const beforeRole=reads;await button('Sign out').click();role='viewer';await login();await page.getByRole('heading',{name:/UFW rules/}).waitFor();assert.equal(await button('Add rule').count(),0);assert.equal(reads,beforeRole);
 assert.deepEqual(errors,[]);
 console.log('PASS actual A2 original preview/apply/confirm/rollback reader equality and lost apply transport refusal without replay');
 console.log('PASS actual built Chromium A2 exact reviewed producer: catalog singleton/digests, explicit host-IN networks, protected/unqualified drift, exact preview and lifecycle, lazy summary before confirm/eager rollback, no arbitrary names, no POST replay, storage and stripped pending recovery-only, IPv4/IPv6, viewer gate.');
}finally{await browser.close();await new Promise(r=>server.close(r));}
