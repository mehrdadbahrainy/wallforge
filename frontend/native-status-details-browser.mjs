import {installDetailsObserver} from './native-status-details-observer.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
const expectedUfwVersion=process.env.WF_EXPECT_UFW_VERSION??'0.36.2-6';
assert.ok(['0.36.2-6','0.36.1-4ubuntu0.1'].includes(expectedUfwVersion),'Exact qualified guest UFW version required');
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid'),ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD,phase=process.env.WF_D1_PHASE;
// Future combined gate only. Root fixture owns actual stock active/inactive or
// pending phase and temporary restricted relay. Browser performs only fixed GET.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_D1==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native D1 GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);assert.ok(['active','inactive','pending'].includes(phase));
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
assert.equal(vm('dpkg-query','-W','-f=${Version}','ufw').trim(),expectedUfwVersion);
const journal='/var/lib/wallforge-agent/pending.json';
const hashes=()=>vm('sha256sum','/etc/default/ufw','/etc/ufw/ufw.conf','/etc/ufw/sysctl.conf','/etc/ufw/user.rules','/etc/ufw/user6.rules','/etc/ufw/before.rules','/etc/ufw/before6.rules','/etc/ufw/after.rules','/etc/ufw/after6.rules',...(phase==='pending'?[journal]:[]));
const live=()=>[vm('iptables','-S'),vm('ip6tables','-S')];
const modules=()=>vm('cat','/proc/modules').split('\n').filter(Boolean).map(s=>s.split(' ')[0]).sort();
const start=hashes(),chains=live(),moduleNames=modules();vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});

try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),reads=[],mutations=[];
 await page.addInitScript(installDetailsObserver);
 let loginPosts=0,logoutPosts=0;
 page.on('request',req=>{const p=new URL(req.url());if(p.origin===url.origin&&req.method()==='POST'){if(p.pathname==='/api/auth/login')loginPosts++;if(p.pathname==='/api/auth/logout')logoutPosts++;}if(p.pathname.endsWith('/firewall/status-details'))reads.push({method:req.method(),hasQuery:!!p.search,hasBody:req.postData()!==null});if(p.pathname.startsWith('/api/host/')&&req.method()!=='GET')mutations.push(p.pathname);});
 const actualDetails=async(index,action)=>{
  assert.equal(await page.evaluate(()=>window.__wfD1DetailsObserve.count()),index,'D1 no unsolicited status read');
  const headers=page.waitForResponse(r=>new URL(r.url()).href===url.origin+'/api/host/firewall/status-details'&&r.request().method()==='GET');
  await action();const received=await headers;
  await page.waitForFunction(i=>window.__wfD1DetailsObserve.settled(i),index,{timeout:10000});
  const record=await page.evaluate(i=>window.__wfD1DetailsObserve.read(i),index);
  assert.ok(record.event==='eof','D1 actual reader did not complete: '+record.event+' '+record.classification);
  assert.equal(record.status,received.status(),'D1 actual Fetch and header status agree');
  if(record.status!==200||record.classification!=='body-json')throw Error('D1 actual status details '+record.status+' '+record.classification);
  assert.equal(await page.evaluate(()=>window.__wfD1DetailsObserve.count()),index+1,'D1 exactly one Fetch per click');
  assert.ok(record.data!==null&&typeof record.data==='object');return record.data;
 };
 const currentLease=async(role,name,instance)=>{const me=await page.evaluate(async()=>{const r=await fetch('/api/auth/me',{cache:'no-store',signal:AbortSignal.timeout(5000)});return {status:r.status,body:r.ok?await r.json():null};});assert.equal(me.status,200);assert.ok(me.body?.role===role&&me.body.userName===name&&typeof me.body.instance==='string'&&me.body.instance.length===32&&(!instance||me.body.instance===instance),'D1 exact expected lease identity');return me.body.instance;};
 await page.goto(url.href);await page.locator('#loginName').fill('wf-d1-browser-admin');await page.locator('#loginPassword').fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();const adminInstance=await currentLease('admin','wf-d1-browser-admin');await page.getByRole('button',{name:'Firewall',exact:true}).click();
 if(phase==='pending'){await page.getByText(/Confirmation pending/).waitFor();await page.getByRole('button',{name:'Close review',exact:true}).click();}
 const panel=page.locator('.ufw-status-details'),button=name=>panel.getByRole('button',{name,exact:true});
 const field=async(label,value)=>{await panel.locator('dl>div').filter({has:page.getByText(label,{exact:true})}).getByText(value,{exact:true}).waitFor();};
 await panel.waitFor();assert.equal(reads.length,0);if(phase==='pending')assert.equal(await page.locator('wf-firewall-rules-table').count(),0);
 const data=await actualDetails(0,()=>button('Read status details').click());
 await panel.getByText('Refresh cooldown: please wait.').waitFor();assert.equal(await button('Refresh status details').isDisabled(),true);
 assert.equal(data.readOnly,true);assert.equal(data.manageable,false);assert.equal(data.observedUfwVersion,expectedUfwVersion);assert.equal(data.configurationStatus,'known');assert.equal(data.effectivePolicy,'not-inspected');assert.equal(data.observationSource,'ufw-status-numbered-chain-presence');
 assert.deepEqual(data.configuration,{enabled:phase!=='inactive',ipv6:true,logging:'low',incoming:'deny',outgoing:'allow',routed:'deny',application:'skip',manageBuiltins:false});
 if(phase==='pending'){
  assert.equal(data.observedManagedStatus,'unknown');assert.equal(data.agreement,'unknown');assert.deepEqual(data.issues,['pending-change-observation-deferred']);
  await panel.getByText(/Pending change: managed status observation deferred/).waitFor();await field('Observed managed status','Unknown');await field('Configured / observed agreement','Unknown');
 }else{
  assert.equal(data.observedManagedStatus,phase);assert.equal(data.agreement,'matches');assert.deepEqual(data.issues,[]);
  await field('Configured enable',phase==='active'?'Enabled':'Disabled');await field('Observed managed status',phase==='active'?'Active':'Inactive');await field('Configured / observed agreement','Matches');
 }
 await panel.getByText(/Effective policy: not inspected/).waitFor();await field('IPv6 support','Enabled');await field('Logging level','low');await field('Default incoming policy','deny');await field('Default outgoing policy','allow');await field('Default routed policy','deny');await field('Default application policy','skip');await field('Manage built-in chains','No');
 assert.deepEqual(reads,[{method:'GET',hasQuery:false,hasBody:false}]);assert.deepEqual(mutations,[]);await currentLease('admin','wf-d1-browser-admin',adminInstance);assert.equal(await page.locator('#session-locked-heading').count(),0);
 if(phase==='active'){
  await panel.getByText('Refresh cooldown: please wait.').waitFor({state:'hidden',timeout:6000});
  const prior=await panel.getByText(/Snapshot received/).elementHandle();assert.ok(prior);
  const reread=await actualDetails(1,()=>button('Refresh status details').click());assert.deepEqual(reread,data);
  await page.waitForFunction(node=>!node.isConnected,prior,{timeout:10000});await panel.getByText(/Snapshot received/).waitFor();await field('Observed managed status','Active');await prior.dispose();await currentLease('admin','wf-d1-browser-admin',adminInstance);assert.equal(await page.locator('#session-locked-heading').count(),0);
  const viewer=process.env.WF_NATIVE_VIEWER_PASSWORD;assert.ok(viewer?.length>=24);
  await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.locator('#loginName').fill('wf-d1-browser-viewer');await page.locator('#loginPassword').fill(viewer);await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();const viewerInstance=await currentLease('viewer','wf-d1-browser-viewer');assert.ok(viewerInstance!==adminInstance);await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByRole('heading',{name:/UFW rules/}).waitFor();
  assert.equal(await panel.count(),0);assert.equal(await page.getByRole('link',{name:'Status details',exact:true}).count(),0);
 }
 assert.equal(reads.length,phase==='active'?2:1);assert.equal(loginPosts,phase==='active'?2:1);assert.equal(logoutPosts,phase==='active'?1:0);assert.deepEqual(mutations,[]);
 assert.equal(hashes(),start);assert.deepEqual(live(),chains);assert.deepEqual(modules(),moduleNames);vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
 console.log('PASS actual installed D1 browser read-only status details phase '+phase+'; immutable native config/rules/live/modules/journal and no mutation.');
}finally{const pages=browser.contexts().flatMap(c=>c.pages());if(pages.length===1){try{console.log('D1 bounded Fetch settlement '+JSON.stringify(await pages[0].evaluate(()=>window.__wfD1DetailsObserve?.summary()??null)));}catch{console.log('D1 Fetch settlement unavailable');}}await browser.close();}
