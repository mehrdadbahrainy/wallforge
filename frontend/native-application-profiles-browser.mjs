import {installLoginObserver,readCurrentLease,matchesLease} from './native-a1-login-observer.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
import {request as httpsRequest} from 'node:https';
import {checkServerIdentity as tlsCheckServerIdentity} from 'node:tls';
import {X509Certificate,createHash} from 'node:crypto';
const expectedUfwVersion=process.env.WF_EXPECT_UFW_VERSION??'0.36.2-6';
assert.ok(['0.36.2-6','0.36.1-4ubuntu0.1'].includes(expectedUfwVersion),'Exact qualified guest UFW version required');
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid'),ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD,phase=process.env.WF_A1_PHASE;
// Future combined gate only. Root fixture owns the trusted synthetic profile
// files, NSS phase and temporary scoped relay. Browser performs read-only GETs.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_A1==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native A1 GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);assert.ok(['db-nss','qualified','untrusted','pending'].includes(phase));
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
assert.equal(vm('dpkg-query','-W','-f=${Version}','ufw').trim(),expectedUfwVersion);
const journal='/var/lib/wallforge-agent/pending.json';
const hashes=()=>vm('sha256sum','/etc/nsswitch.conf','/etc/services','/etc/ufw/user.rules','/etc/ufw/user6.rules','/etc/ufw/ufw.conf','/etc/default/ufw','/etc/ufw/sysctl.conf','/etc/ufw/applications.d/wf-a1-safe',...(phase==='pending'?[journal]:[]));
const live=()=>[vm('iptables','-S'),vm('ip6tables','-S')];
const start=hashes(),chains=live();vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
const trace=[],allowed=new Set(['/api/host/firewall','/api/host/firewall/rules','/api/host/firewall/changes/pending','/api/host/firewall/application-profiles','/api/auth/login','/api/auth/logout','/api/auth/me','/api/auth/csrf','/api/auth/renew']);const t0=performance.now();
const point=(req,event,status)=>{const u=new URL(req.url());if(u.origin!==url.origin||!allowed.has(u.pathname)||trace.length>=128)return;trace.push({ms:Math.round(performance.now()-t0),endpoint:u.pathname,method:req.method(),event,...(status===undefined?{}:{status})});};
// Observe the actual Angular 22 FetchBackend consumption, not CDP's body
// cache or XHR (provideHttpClient defaults to FetchBackend). Preserve the
// original fetch/Response/reader promises and values. No additional read,
// clone, tee, cancel, intercept, request replay or backpressure change.
const installCatalogueObserver=({watchHost=false}={})=>{
 const catalogueTarget=location.origin+'/api/host/firewall/application-profiles',hostTarget=location.origin+'/api/host/firewall',records=[],hostRecords=[],matchedBodies=new WeakMap(),limit=400000;
 let count=0,hostCount=0;
 function wrapReader(body,reader){
  const state=matchedBodies.get(body);if(!state)return;
  if(state.reader){state.fail('observer-error','multiple-readers');return;}
  state.reader=reader;
  const originalRead=reader.read,originalCancel=reader.cancel;
  try{
   Object.defineProperty(reader,'read',{configurable:true,writable:true,value:function(...args){
    let promise;try{promise=Reflect.apply(originalRead,this,args);}catch(error){if(this===reader)state.fail('read-rejection','read-threw');throw error;}
    if(this===reader)promise.then(value=>{try{state.consume(value);}catch{state.fail('observer-error','unreadable-chunk');}},()=>state.fail('read-rejection','read-rejected'));
    return promise;
   }});
   Object.defineProperty(reader,'cancel',{configurable:true,writable:true,value:function(...args){
    if(this===reader)state.cancel('reader-cancel');return Reflect.apply(originalCancel,this,args);
   }});
  }catch{state.fail('observer-error','reader-observation-unavailable');}
 }
 const original=window.fetch;
 window.fetch=function(...args){
  const promise=Reflect.apply(original,this,args);
  let target=null;try{if(typeof args[0]==='string'&&typeof (args[1]?.method??'GET')==='string'&&(args[1]?.method??'GET').toUpperCase()==='GET')target=new URL(args[0],location.href).href;}catch{}
  if(target!==catalogueTarget&&(!watchHost||target!==hostTarget))return promise;
  const isHost=target===hostTarget;
  if(isHost){hostCount++;if(hostCount>1)return promise;}else{count++;if(count>2)return promise;}
  const record={event:'pending',status:null,classification:'pending',bytes:0,afterEofAbort:false,afterEofCancel:false,data:null};(isHost?hostRecords:records).push(record);
  const signal=args[1]?.signal;let buffer=null,terminal=false;
  const finish=(event,classification)=>{if(terminal)return;terminal=true;record.event=event;record.classification=classification;buffer=null;if(signal instanceof AbortSignal&&event!=='eof')signal.removeEventListener('abort',onAbort);};
  const onAbort=()=>{if(record.event==='eof'){record.afterEofAbort=true;return;}finish('abort','original-signal-abort');};
  const state={reader:null,fail:finish,cancel:(kind)=>{if(record.event==='eof')record.afterEofCancel=true;else finish('cancel',kind);},consume:value=>{
   if(terminal)return;
   if(value.done){
    try{
     const raw=new TextDecoder('utf-8',{fatal:true}).decode(buffer?.subarray(0,record.bytes));
     if(record.status!==200){let classification='other-http';if(record.status===409){classification='agent-or-other-conflict';if(raw.length<=2048){try{if(JSON.parse(raw)?.error==='Another firewall request is in progress.')classification='api-single-request-busy';}catch{classification='unclassified-conflict';}}}finish('eof',classification);return;}
     try{record.data=JSON.parse(raw);finish('eof','body-json');}catch{finish('eof','invalid-json');}
    }catch{finish('eof','invalid-utf8');}return;
   }
   const chunk=value.value;
   if(!(chunk instanceof Uint8Array)){finish('observer-error','unreadable-chunk');return;}
   if(chunk.byteLength>limit-record.bytes){finish('oversize','response-byte-limit');return;}
   if(buffer===null)buffer=new Uint8Array(limit);
   buffer.set(chunk,record.bytes);record.bytes+=chunk.byteLength;
  }};
  if(!(signal instanceof AbortSignal))finish('observer-error','missing-original-signal');
  else{signal.addEventListener('abort',onAbort,{once:true});if(signal.aborted)onAbort();}
  promise.then(response=>{
   try{
    if(terminal)return;record.status=response.status;
    if(response.url!==target){finish('observer-error','unexpected-response-url');return;}
    const body=response.body;if(!body){finish('observer-error','missing-response-body');return;}
    matchedBodies.set(body,state);
    const originalGetReader=body.getReader,originalCancel=body.cancel;
    Object.defineProperty(body,'getReader',{configurable:true,writable:true,value:function(...args){
     let reader;try{reader=Reflect.apply(originalGetReader,this,args);}catch(error){if(this===body)state.fail('observer-error','reader-unavailable');throw error;}
     if(this===body)wrapReader(body,reader);return reader;
    }});
    Object.defineProperty(body,'cancel',{configurable:true,writable:true,value:function(...args){
     if(this===body)state.cancel('body-cancel');return Reflect.apply(originalCancel,this,args);
    }});
   }catch{finish('observer-error','body-observation-unavailable');}
  },()=>finish('fetch-rejection','fetch-rejected'));
  return promise;
 };
 Object.defineProperty(window,'__wfA1CatalogueObserve',{value:Object.freeze({
  count:()=>count,
  settled:index=>!!records[index]&&records[index].event!=='pending',
  read:index=>records[index]??null,
  hostSettled:()=>!!hostRecords[0]&&hostRecords[0].event!=='pending',
  hostRead:()=>hostRecords[0]??null,hostCount:()=>hostCount,
  summary:()=>({count,events:records.map(({event,status,classification,bytes,afterEofAbort,afterEofCancel})=>({event,status,classification,bytes,afterEofAbort,afterEofCancel})),hostCount,hostEvents:hostRecords.map(({event,status,classification,bytes,afterEofAbort,afterEofCancel})=>({event,status,classification,bytes,afterEofAbort,afterEofCancel}))})
 }),configurable:false,writable:false});
};
// The untrusted fixture intentionally has a dangling symlink from the API's
// PrivateTmp mount namespace. Only this exact fail-closed rule-table alert is
// expected; no generic global alert waiver, transport/body failure or replay.
const verifyUntrustedHostProof=async(page,structuredGets)=>{
 const expected='UFW status cannot be read. Check the documented sudoers permission.';
 await page.waitForFunction(()=>window.__wfA1CatalogueObserve.hostSettled(),null,{timeout:10000});
 const host=await page.evaluate(()=>window.__wfA1CatalogueObserve.hostRead());
 assert.ok(host?.event==='eof'&&host.status===200&&host.classification==='body-json','A1 original host status must complete actual reader EOF200');
 assert.ok(isDeepStrictEqual(host.data,{available:false,status:'unavailable',rules:[],error:expected}),'A1 exact expected unavailable host status body');
 assert.equal(await page.evaluate(()=>window.__wfA1CatalogueObserve.hostCount()),1,'A1 original host status only, no reread');
 assert.equal(structuredGets,0,'A1 no structured rule GET when host status unavailable');
 assert.equal(await page.locator('#session-locked-heading').count(),0,'A1 no session verification lock');
 assert.equal(await page.locator('.profile-catalogue [role=alert]:visible').count(),0,'A1 no catalogue error');
 const table=page.locator('.firewall-rule-table'),alert=table.locator('[role=alert]:visible');
 assert.equal(await page.locator('[role=alert]:visible').count(),1,'A1 exactly one expected visible alert, no other app alert');
 assert.equal(await alert.count(),1,'A1 expected alert only in rule table');
 assert.ok((await alert.innerText()).trim()===expected,'A1 fixed rule-table unavailable message');
 assert.equal(await table.getByRole('button',{name:'Add rule',exact:true}).isDisabled(),true,'A1 add disabled');
 assert.equal(await table.locator('tbody tr').count(),0,'A1 no mutable rule rows');
 assert.equal(await table.getByRole('button',{name:/^(Edit rule|Delete rule|Enable rule|Disable rule|Discard disabled rule) /}).count(),0,'A1 no rule actions');
 const global=page.getByRole('button',{name:/^(Enable|Disable) UFW$/});
 for(let i=0;i<await global.count();i++)assert.equal(await global.nth(i).isDisabled(),true,'A1 global change disabled');
 console.log('A1 exact expected host-unavailable proof '+JSON.stringify({host:200,actualEof:true,unavailable:true,tableAlertOnly:true,structuredGets:0,ruleActionsDisabled:true,catalogueAlert:false,sessionLock:false}));
};
// The exact old cookie stays only in memory. Same CA/IP/SPKI trust as the
// genuine native idle gate; no retry or browser-cookie mutation.
const pinnedPeerIdentity=(host,peer,expectedPin)=>{
 const normalError=tlsCheckServerIdentity(host,peer);if(normalError)return normalError;
 try{
  const actualPin=createHash('sha256').update(new X509Certificate(peer.raw).publicKey.export({type:'spki',format:'der'})).digest('base64');
  if(actualPin!==expectedPin)return new Error('Native TLS peer pin mismatch');
 }catch{return new Error('Native TLS peer certificate unavailable');}
};
const oldLeaseStatus=async cookie=>{
 const ca=vm('cat','/opt/wallforge/tls/localhost.crt'),certificate=new X509Certificate(ca);
 assert.equal(certificate.checkIP('127.0.0.1'),'127.0.0.1');
 assert.ok(createHash('sha256').update(certificate.publicKey.export({type:'spki',format:'der'})).digest('base64')===pin,'Native certificate pin mismatch');
 return await new Promise((resolve,reject)=>{
  const req=httpsRequest(new URL('/api/auth/me',url),{method:'GET',ca,rejectUnauthorized:true,checkServerIdentity:(host,peer)=>pinnedPeerIdentity(host,peer,pin),signal:AbortSignal.timeout(5000),headers:{Cookie:cookie.name+'='+cookie.value}},response=>{
   response.resume();response.once('end',()=>resolve(response.statusCode));response.once('error',()=>reject(new Error('Old lease response failed')));
  });
  req.setTimeout(5000,()=>req.destroy(new Error('Old lease read timed out')));
  req.once('error',()=>reject(new Error('Old lease read failed')));req.end();
 });
};
let loginPosts=0,logoutPosts=0;
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),reads=[],mutations=[];let structuredGets=0;
 await page.addInitScript(installCatalogueObserver,{watchHost:phase==='untrusted'});await page.addInitScript(installLoginObserver);
 page.on('response',res=>point(res.request(),'response',res.status()));page.on('requestfinished',req=>point(req,'end'));page.on('requestfailed',req=>point(req,'failure'));
 page.on('request',req=>{point(req,'start');const p=new URL(req.url());if(p.origin===url.origin&&p.pathname==='/api/host/firewall/rules'&&req.method()==='GET')structuredGets++;if(p.origin===url.origin&&req.method()==='POST'){if(p.pathname==='/api/auth/login')loginPosts++;if(p.pathname==='/api/auth/logout')logoutPosts++;}if(p.pathname.endsWith('/firewall/application-profiles'))reads.push({method:req.method(),hasQuery:!!p.search,hasBody:req.postData()!==null});if(p.pathname.startsWith('/api/host/')&&req.method()!=='GET')mutations.push(p.pathname);});
 const actualCatalogue=async(index,action)=>{
  const exact=()=>page.waitForResponse(r=>new URL(r.url()).href===url.origin+'/api/host/firewall/application-profiles'&&r.request().method()==='GET');
  assert.equal(await page.evaluate(()=>window.__wfA1CatalogueObserve.count()),index,'A1 no unsolicited catalogue request');
  const headers=exact();await action();const received=await headers;
  await page.waitForFunction(i=>window.__wfA1CatalogueObserve.settled(i),index,{timeout:10000});
  const record=await page.evaluate(i=>window.__wfA1CatalogueObserve.read(i),index);
  assert.ok(record.event==='eof','A1 actual reader did not complete: '+record.event+' '+record.classification);
  assert.equal(record.status,received.status(),'A1 actual Fetch and header status agree');
  if(record.status!==200||record.classification!=='body-json')throw Error('A1 actual catalogue '+record.status+' '+record.classification);
  assert.equal(await page.evaluate(()=>window.__wfA1CatalogueObserve.count()),index+1,'A1 exactly one actual Fetch per click');
  assert.ok(record.data!==null&&typeof record.data==='object','A1 actual response is JSON');return record.data;
 };
 const currentAdmin=async(instance)=>{
  const me=await page.evaluate(readCurrentLease);
  assert.equal(me.status,200,'A1 current admin status after catalogue refresh');
  assert.ok(matchesLease(me,'wf-a1-browser-admin','admin','native',instance),'A1 actual /me EOF and same verified admin lease after refresh');
  assert.equal(await page.locator('#session-locked-heading').count(),0,'A1 no session verification lock');
  if(phase==='untrusted')await verifyUntrustedHostProof(page,structuredGets);
  else assert.equal(await page.locator('[role=alert]:visible').count(),0,'A1 no visible app error after refresh');
  console.log('A1 refresh auth proof '+JSON.stringify({me:200,sameAdminInstance:true,sessionLock:false,unexpectedAppAlert:false}));
 };
 const authResponse=(path)=>page.waitForResponse(r=>new URL(r.url()).origin===url.origin&&new URL(r.url()).pathname===path&&r.request().method()==='POST');
 const login=async(name,secret,role)=>{
  await page.locator('#loginName').fill(name);await page.locator('#loginPassword').fill(secret);
  const index=await page.evaluate(()=>window.__wfA1LoginObserve.count());assert.equal(index,loginPosts,'A1 no unsolicited login Fetch');
  const response=authResponse('/api/auth/login');await page.getByRole('button',{name:'Sign in',exact:true}).click();
  const signed=await response;assert.equal(signed.status(),200,'A1 exact login POST status');
  await page.waitForFunction(i=>window.__wfA1LoginObserve.settled(i),index,{timeout:10000});
  const lease=await page.evaluate(i=>window.__wfA1LoginObserve.read(i),index);assert.ok(matchesLease(lease,name,role,'native'),'A1 actual original login reader EOF and expected typed lease');assert.equal(lease.status,signed.status());assert.equal(await page.evaluate(()=>window.__wfA1LoginObserve.count()),index+1,'A1 exactly one actual login Fetch');
  await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
  const me=await page.evaluate(readCurrentLease);
  assert.equal(me.status,200,'A1 authenticated current lease GET status');assert.ok(matchesLease(me,name,role,'native',lease.data.instance),'A1 actual /me EOF, current role and matching instance');
  console.log('A1 auth proof '+JSON.stringify({login:200,me:200,expectedRole:true,expectedUser:true,matchingInstance:true,loginReaderEof:true,meReaderEof:true}));return lease.data.instance;
 };
 await page.goto(url.href);const adminInstance=await login('wf-a1-browser-admin',password,'admin');
 await page.getByRole('button',{name:'Firewall',exact:true}).click();
 if(phase==='pending'){await page.getByText(/Confirmation pending/).waitFor();await page.getByRole('button',{name:'Close review',exact:true}).click();}
 const panel=page.locator('.profile-catalogue'),region=page.getByRole('region',{name:'Installed application profiles, scroll horizontally if needed'}),button=name=>panel.getByRole('button',{name,exact:true});
 await panel.waitFor();assert.equal(reads.length,0);if(phase==='pending')assert.equal(await page.locator('wf-firewall-rules-table').count(),0);
 const data=await actualCatalogue(0,()=>button('Browse installed profiles').click());
 assert.equal(data.readOnly,true);assert.equal(data.manageable,false);assert.equal(data.observedUfwVersion,expectedUfwVersion);assert.ok(data.items.every(r=>!r.manageable&&r.activeRuleStatus==='not-inspected'));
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
 const statusText=data.available?'Verified catalogue · read-only':'Catalogue unavailable for verification';
 const prior=await panel.getByText(statusText,{exact:true}).elementHandle();assert.ok(!!prior,'A1 prior rendered result identity required');
 const refreshed=await actualCatalogue(1,()=>button('Refresh installed profiles').click());
 assert.ok(isDeepStrictEqual(refreshed,data),'A1 exact actual catalogue bodies differ');
 await page.waitForFunction(node=>!node.isConnected,prior,{timeout:10000});
 await panel.getByText(statusText,{exact:true}).waitFor();await prior.dispose();
 if(phase==='db-nss')await panel.getByText(/only services: files is supported/).waitFor();
 else if(phase==='untrusted'){await panel.getByText('Untrusted or unreadable source file',{exact:true}).waitFor();}
 else{
  await panel.getByLabel('Filter application profiles',{exact:true}).fill('WF A1 Safe');
  await region.getByText('TCP 18080',{exact:true}).waitFor();await region.getByText('UDP 18082:18084',{exact:true}).waitFor();
 }
 await currentAdmin(adminInstance);
 console.log('A1 refreshed catalogue proof '+JSON.stringify({actualReaderEofs:2,sameBodies:true,oldResultDetached:true,freshExpectedResult:true}));
 assert.deepEqual(reads,[{method:'GET',hasQuery:false,hasBody:false},{method:'GET',hasQuery:false,hasBody:false}]);assert.deepEqual(mutations,[]);
 if(phase==='qualified'){
  const viewer=process.env.WF_NATIVE_VIEWER_PASSWORD;assert.ok(viewer?.length>=24);
  const oldCookie=(await page.context().cookies(url.href)).find(c=>c.name==='__Host-wallforge-session');assert.ok(!!oldCookie&&typeof oldCookie.value==='string'&&oldCookie.value.length>0&&oldCookie.secure&&oldCookie.httpOnly&&oldCookie.sameSite==='Strict'&&oldCookie.path==='/','A1 exact old authenticated cookie absent');
  const logout=authResponse('/api/auth/logout');await page.getByRole('button',{name:'Sign out',exact:true}).click();assert.equal((await logout).status(),204,'A1 exact logout POST status');
  await page.locator('#loginName').waitFor();assert.equal(await oldLeaseStatus(oldCookie),401,'A1 exact old cookie must be rejected');
  console.log('A1 auth proof '+JSON.stringify({logout:204,oldCookieMe:401}));
  const viewerInstance=await login('wf-a1-browser-viewer',viewer,'viewer');assert.ok(viewerInstance!==adminInstance,'A1 viewer instance must differ');
  await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByRole('heading',{name:/UFW rules/}).waitFor();
  assert.equal(await panel.count(),0);assert.equal(await page.getByRole('link',{name:'Application profiles',exact:true}).count(),0);
  assert.equal(reads.length,2);assert.deepEqual(mutations,[]);
 }
 assert.equal(loginPosts,phase==='qualified'?2:1,'A1 exact login count without retry');assert.equal(logoutPosts,phase==='qualified'?1:0,'A1 exact logout count');
 if(phase==='untrusted'){assert.equal(structuredGets,0,'A1 no structured GET throughout untrusted phase');assert.equal(await page.evaluate(()=>window.__wfA1CatalogueObserve.hostCount()),1,'A1 no host status reread throughout untrusted phase');}
 assert.equal(hashes(),start);assert.deepEqual(live(),chains);
 vm('test',...(phase==='pending'?[]:['!']),'-e',journal);
 console.log('PASS actual installed A1 browser read-only catalogue phase '+phase+'; immutable native profile/NSS/firewall/config/journal observations and no mutation.');
}finally{const pages=browser.contexts().flatMap(c=>c.pages());if(pages.length===1){try{console.log('A1 bounded Fetch settlement '+JSON.stringify(await pages[0].evaluate(()=>window.__wfA1CatalogueObserve?.summary()??null)));}catch{console.log('A1 Fetch settlement unavailable');}}if(pages.length===1){try{console.log('A1 bounded login Fetch settlement '+JSON.stringify(await pages[0].evaluate(()=>window.__wfA1LoginObserve?.summary()??null)));}catch{console.log('A1 login Fetch settlement unavailable');}}console.log('A1 bounded auth counts '+JSON.stringify({loginPosts,logoutPosts}));console.log('A1 bounded endpoint timing '+JSON.stringify(trace));await browser.close();}
