import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid'),ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD,phase=process.env.WF_D1_PHASE;
// Future combined gate only. Root fixture owns actual stock active/inactive or
// pending phase and temporary restricted relay. Browser performs only fixed GET.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_D1==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native D1 GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);assert.ok(['active','inactive','pending'].includes(phase));
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
const journal='/var/lib/wallforge-agent/pending.json';
const hashes=()=>vm('sha256sum','/etc/default/ufw','/etc/ufw/ufw.conf','/etc/ufw/sysctl.conf','/etc/ufw/user.rules','/etc/ufw/user6.rules','/etc/ufw/before.rules','/etc/ufw/before6.rules','/etc/ufw/after.rules','/etc/ufw/after6.rules',...(phase==='pending'?[journal]:[]));
const live=()=>[vm('iptables','-S'),vm('ip6tables','-S')];
const modules=()=>vm('cat','/proc/modules').split('\n').filter(Boolean).map(s=>s.split(' ')[0]).sort();
const start=hashes(),chains=live(),moduleNames=modules();vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),reads=[],mutations=[];
 page.on('request',req=>{const p=new URL(req.url());if(p.pathname.endsWith('/firewall/status-details'))reads.push({method:req.method(),search:p.search,body:req.postData()});if(p.pathname.startsWith('/api/host/')&&req.method()!=='GET')mutations.push(p.pathname);});
 await page.goto(url.href);await page.locator('#loginName').fill('wf-d1-browser-admin');await page.locator('#loginPassword').fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Firewall',exact:true}).click();
 if(phase==='pending'){await page.getByText(/Confirmation pending/).waitFor();await page.getByRole('button',{name:'Close review',exact:true}).click();}
 const panel=page.locator('.ufw-status-details'),button=name=>panel.getByRole('button',{name,exact:true});
 const field=async(label,value)=>{await panel.locator('dl>div').filter({has:page.getByText(label,{exact:true})}).getByText(value,{exact:true}).waitFor();};
 await panel.waitFor();assert.equal(reads.length,0);
 const response=page.waitForResponse(r=>r.url().endsWith('/firewall/status-details'));await button('Read status details').click();const res=await response;assert.equal(res.status(),200);const data=await res.json();
 await panel.getByText('Refresh cooldown: please wait.').waitFor();assert.equal(await button('Refresh status details').isDisabled(),true);
 assert.equal(data.readOnly,true);assert.equal(data.manageable,false);assert.equal(data.observedUfwVersion,'0.36.2-6');assert.equal(data.configurationStatus,'known');assert.equal(data.effectivePolicy,'not-inspected');assert.equal(data.observationSource,'ufw-status-numbered-chain-presence');
 assert.deepEqual(data.configuration,{enabled:phase!=='inactive',ipv6:true,logging:'low',incoming:'deny',outgoing:'allow',routed:'deny',application:'skip',manageBuiltins:false});
 if(phase==='pending'){
  assert.equal(data.observedManagedStatus,'unknown');assert.equal(data.agreement,'unknown');assert.deepEqual(data.issues,['pending-change-observation-deferred']);
  await panel.getByText(/Pending change: managed status observation deferred/).waitFor();await field('Observed managed status','Unknown');await field('Configured / observed agreement','Unknown');
 }else{
  assert.equal(data.observedManagedStatus,phase);assert.equal(data.agreement,'matches');assert.deepEqual(data.issues,[]);
  await field('Configured enable',phase==='active'?'Enabled':'Disabled');await field('Observed managed status',phase==='active'?'Active':'Inactive');await field('Configured / observed agreement','Matches');
 }
 await panel.getByText(/Effective policy: not inspected/).waitFor();await field('IPv6 support','Enabled');await field('Logging level','low');await field('Default incoming policy','deny');await field('Default outgoing policy','allow');await field('Default routed policy','deny');await field('Default application policy','skip');await field('Manage built-in chains','No');
 assert.deepEqual(reads,[{method:'GET',search:'',body:null}]);assert.deepEqual(mutations,[]);
 if(phase==='active'){
  await panel.getByText('Refresh cooldown: please wait.').waitFor({state:'hidden',timeout:6000});
  const second=page.waitForResponse(r=>r.url().endsWith('/firewall/status-details'));await button('Refresh status details').click();const reread=await second;assert.equal(reread.status(),200);assert.deepEqual(await reread.json(),data);
  const viewer=process.env.WF_NATIVE_VIEWER_PASSWORD;assert.ok(viewer?.length>=24);
  await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.locator('#loginName').fill('wf-d1-browser-viewer');await page.locator('#loginPassword').fill(viewer);await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByRole('heading',{name:/UFW rules/}).waitFor();
  assert.equal(await panel.count(),0);assert.equal(await page.getByRole('link',{name:'Status details',exact:true}).count(),0);
 }
 assert.equal(reads.length,phase==='active'?2:1);assert.deepEqual(mutations,[]);
 assert.equal(hashes(),start);assert.deepEqual(live(),chains);assert.deepEqual(modules(),moduleNames);vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
 console.log('PASS actual installed D1 browser read-only status details phase '+phase+'; immutable native config/rules/live/modules/journal and no mutation.');
}finally{await browser.close();}
