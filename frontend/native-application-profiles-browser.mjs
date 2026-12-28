import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid'),ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD,phase=process.env.WF_A1_PHASE;
// Future combined gate only. Root fixture owns the trusted synthetic profile
// files, NSS phase and temporary scoped relay. Browser performs read-only GETs.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_A1==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native A1 GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);assert.ok(['db-nss','qualified','untrusted','pending'].includes(phase));
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
const journal='/var/lib/wallforge-agent/pending.json';
const hashes=()=>vm('sha256sum','/etc/nsswitch.conf','/etc/services','/etc/ufw/user.rules','/etc/ufw/user6.rules','/etc/ufw/ufw.conf','/etc/default/ufw','/etc/ufw/sysctl.conf','/etc/ufw/applications.d/wf-a1-safe',...(phase==='pending'?[journal]:[]));
const live=()=>[vm('iptables','-S'),vm('ip6tables','-S')];
const start=hashes(),chains=live();vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
const trace=[],allowed=new Set(['/api/host/firewall','/api/host/firewall/rules','/api/host/firewall/changes/pending','/api/host/firewall/application-profiles']);const t0=performance.now();
const point=(req,event,status)=>{const u=new URL(req.url());if(u.origin!==url.origin||!allowed.has(u.pathname)||trace.length>=128)return;trace.push({ms:Math.round(performance.now()-t0),endpoint:u.pathname,event,...(status===undefined?{}:{status})});};
const checked=async(res)=>{if(res.status()===200)return res.json();let classification='other-http';if(res.status()===409){classification='agent-or-other-conflict';try{const raw=await res.text();if(raw.length<=2048&&JSON.parse(raw)?.error==='Another firewall request is in progress.')classification='api-single-request-busy';}catch{classification='unclassified-conflict';}}throw Error('Catalogue HTTP '+res.status()+' '+classification);};
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),reads=[],mutations=[];
 page.on('response',res=>point(res.request(),'response',res.status()));page.on('requestfinished',req=>point(req,'end'));page.on('requestfailed',req=>point(req,'failure'));
 page.on('request',req=>{point(req,'start');const p=new URL(req.url());if(p.pathname.endsWith('/firewall/application-profiles'))reads.push({method:req.method(),hasQuery:!!p.search,hasBody:req.postData()!==null});if(p.pathname.startsWith('/api/host/')&&req.method()!=='GET')mutations.push(p.pathname);});
 await page.goto(url.href);await page.locator('#loginName').fill('wf-a1-browser-admin');await page.locator('#loginPassword').fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Firewall',exact:true}).click();
 if(phase==='pending'){await page.getByText(/Confirmation pending/).waitFor();await page.getByRole('button',{name:'Close review',exact:true}).click();}
 const panel=page.locator('.profile-catalogue'),region=page.getByRole('region',{name:'Installed application profiles, scroll horizontally if needed'}),button=name=>panel.getByRole('button',{name,exact:true});
 await panel.waitFor();assert.equal(reads.length,0);if(phase==='pending')assert.equal(await page.locator('wf-firewall-rules-table').count(),0);
 const response=page.waitForResponse(r=>r.url().endsWith('/firewall/application-profiles'));await button('Browse installed profiles').click();const res=await response;const data=await checked(res);
 assert.equal(data.readOnly,true);assert.equal(data.manageable,false);assert.equal(data.observedUfwVersion,'0.36.2-6');assert.ok(data.items.every(r=>!r.manageable&&r.activeRuleStatus==='not-inspected'));
 if(phase==='db-nss'||phase==='untrusted'){
  assert.equal(data.available,false);assert.equal(data.catalogSha256,null);assert.ok(data.items.every(r=>!r.available));await panel.getByText('Catalogue unavailable for verification',{exact:true}).waitFor();
  if(phase==='db-nss'){assert.ok(data.issues.includes('service-nss-unqualified'));await panel.getByText(/only services: files is supported/).waitFor();}
  else{assert.ok(data.issues.includes('untrusted-or-unreadable-file'));assert.ok(data.issues.includes('malformed-file'));assert.ok(!data.items.some(r=>r.name==='WF A1 Outside'));await panel.getByText('Untrusted or unreadable source file',{exact:true}).waitFor();}
 }else{
  assert.equal(data.available,true);await panel.getByText('Verified catalogue · read-only',{exact:true}).waitFor();const safe=data.items.find(r=>r.name==='WF A1 Safe');assert.ok(safe?.available);
  assert.deepEqual(safe.numericExpansion,[{protocol:'tcp',ports:[[18080,18080]],implicitProtocol:false},{protocol:'udp',ports:[[18082,18084]],implicitProtocol:false}]);
  assert.equal(safe.sourceFile,'wf-a1-safe');assert.equal(safe.sourceSha256,vm('sha256sum','/etc/ufw/applications.d/wf-a1-safe').trim().split(/\s+/)[0]);
  const filter=panel.getByLabel('Filter application profiles',{exact:true});await filter.fill('WF A1 Safe');
  await region.getByText('TCP 18080',{exact:true}).waitFor();await region.getByText('UDP 18082:18084',{exact:true}).waitFor();await region.getByText('IP family unspecified · active rules not inspected',{exact:true}).waitFor();
  await filter.fill('WF A1 Protected');await region.getByText('Contains SSH/management port',{exact:true}).waitFor();
  await filter.fill('WF A1 Duplicate');await region.getByText('Duplicate installed profile name',{exact:true}).first().waitFor();assert.equal(await region.getByText('Duplicate installed profile name',{exact:true}).count(),2);
  await filter.fill('WF A1 Inherited');await region.getByText('Inherited DEFAULT fields',{exact:true}).waitFor();
  await filter.fill('WF A1 Named');await region.getByText('No complete bounded numeric expansion',{exact:true}).waitFor();
 }
 assert.deepEqual(reads,[{method:'GET',hasQuery:false,hasBody:false}]);assert.deepEqual(mutations,[]);
 const second=page.waitForResponse(r=>r.url().endsWith('/firewall/application-profiles'));await button('Refresh installed profiles').click();const reread=await second;assert.deepEqual(await checked(reread),data);
 assert.deepEqual(reads,[{method:'GET',hasQuery:false,hasBody:false},{method:'GET',hasQuery:false,hasBody:false}]);assert.deepEqual(mutations,[]);
 if(phase==='qualified'){
  const viewer=process.env.WF_NATIVE_VIEWER_PASSWORD;assert.ok(viewer?.length>=24);
  await page.getByRole('button',{name:'Sign out',exact:true}).click();
  await page.locator('#loginName').fill('wf-a1-browser-viewer');await page.locator('#loginPassword').fill(viewer);await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByRole('heading',{name:/UFW rules/}).waitFor();
  assert.equal(await panel.count(),0);assert.equal(await page.getByRole('link',{name:'Application profiles',exact:true}).count(),0);
  assert.equal(reads.length,2);assert.deepEqual(mutations,[]);
 }
 assert.equal(hashes(),start);assert.deepEqual(live(),chains);
 vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
 console.log('PASS actual installed A1 browser read-only catalogue phase '+phase+'; immutable native profile/NSS/firewall/config/journal observations and no mutation.');
}finally{console.log('A1 bounded endpoint timing '+JSON.stringify(trace));await browser.close();}
