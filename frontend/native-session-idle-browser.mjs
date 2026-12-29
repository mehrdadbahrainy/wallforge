// Genuine production idle session and independent Safe Apply timer on the
// disposable native CI VM only. No injected clock or shorter product policy.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
import {request as httpsRequest} from 'node:https';
import {X509Certificate,createHash} from 'node:crypto';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid');
const ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD;
assert.ok(process.env.GITHUB_ACTIONS==='true'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
const delay=ms=>new Promise(r=>setTimeout(r,ms));
// Out-of-band, read-only inspection of the exact fixed disposable VM created
// by this workflow. Never use an API read to trigger/recover the tested timer.
const vmRead=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
const fileHashes=()=>vmRead('sha256sum','/etc/ufw/user.rules','/etc/ufw/user6.rules').trim();
const auth='/api/auth/',changes='/api/host/firewall/changes/';
// Observe the exact old cookie independently, without changing browser state.
// The actual UI must sign out on its own first; this request is read-only and
// uses the ephemeral guest CA, not a certificate-verification bypass.
const oldLeaseStatus=async cookie=>{
 const ca=vmRead('cat','/opt/wallforge/tls/localhost.crt');
 const certificate=new X509Certificate(ca);
 assert.equal(certificate.checkIP('127.0.0.1'),'127.0.0.1');
 assert.equal(createHash('sha256').update(certificate.publicKey.export({type:'spki',format:'der'})).digest('base64'),pin);
 return await new Promise((resolve,reject)=>{
  const req=httpsRequest(new URL(auth+'me',url),{method:'GET',ca,signal:AbortSignal.timeout(5000),headers:{Cookie:cookie.name+'='+cookie.value}},response=>{
   response.resume();response.once('end',()=>resolve(response.statusCode));response.once('error',reject);
  });
  req.setTimeout(5000,()=>req.destroy(new Error('Authoritative old-lease read timed out')));
  req.once('error',reject);req.end();
 });
};
const get=async(page,path,expected=200)=>{
 const result=await page.evaluate(async p=>{const r=await fetch(p,{cache:'no-store',signal:AbortSignal.timeout(5000)});return {status:r.status,body:await r.json().catch(()=>null)}},path);
 assert.equal(result.status,expected,path);
 return result.body;
};
const readRules=async page=>{
 for(const ms of [0,300,700]) {
  if(ms)await delay(ms);
  const out=await page.evaluate(async()=>{const r=await fetch('/api/host/firewall/rules',{cache:'no-store',signal:AbortSignal.timeout(5000)});return {status:r.status,body:await r.json()}});
  if(out.status===200)return out.body;
  assert.equal(out.status,409);assert.equal(out.body.error,'Another firewall request is in progress.');
 }
 throw new Error('Exact read-only contention exhausted');
};
const login=async()=>{
 const context=await browser.newContext({viewport:{width:1280,height:800}});
 const page=await context.newPage(),mutations=[],renewals=[],authEvents=[],authPosts=[];
 const recordAuth=x=>{if(authEvents.length===12)authEvents.shift();authEvents.push(x);};
 page.on('response',r=>{if(new URL(r.url()).pathname===auth+'me')recordAuth({status:r.status()});});
 page.on('requestfailed',r=>{if(new URL(r.url()).pathname===auth+'me')recordAuth({failure:r.failure()?.errorText});});
 page.on('request',req=>{
  const p=new URL(req.url()).pathname;
  if(req.method()==='POST'&&p.startsWith(changes))mutations.push(p.slice(changes.length));
  if(req.method()==='POST'&&p===auth+'renew')renewals.push(p);
  if(req.method()==='POST'&&p.startsWith(auth))authPosts.push(p.slice(auth.length));
 });
 await page.goto(url.href);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await page.locator('#loginName').fill('wf-browser-admin');await page.locator('#loginPassword').fill(password);
 await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 const initial=await get(page,auth+'me');
 assert.equal(Date.parse(initial.expiresAtUtc)-Date.parse(initial.issuedAtUtc),20*60*1000);
 assert.equal(Date.parse(initial.absoluteExpiresAtUtc)-Date.parse(initial.issuedAtUtc),8*60*60*1000);
 return {context,page,initial,mutations,renewals,authEvents,authPosts};
};
async function atRemaining(lease,target){
 const end=Date.now()+21*60*1000;
 while(Date.now()<end){
  const requestedAt=performance.now();
  const observation=await lease.page.evaluate(async()=>{
   const requestedAt=performance.now();
   const response=await fetch('/api/auth/me',{cache:'no-store',signal:AbortSignal.timeout(5000)});
   const current=await response.json();
   return {status:response.status,current,requestedAt,receivedAt:performance.now()};
  });
  const receivedAt=performance.now(),current=observation.current;
  assert.equal(observation.status,200);
  assert.equal(current.instance,lease.initial.instance);
  assert.equal(current.expiresAtUtc,lease.initial.expiresAtUtc,'Passive reads or browser polling must not renew');
  const remaining=Date.parse(current.expiresAtUtc)-Date.parse(current.serverTimeUtc);
  if(remaining<=target){assert.ok(remaining>0);return {remaining,earliest:requestedAt+remaining,latest:receivedAt+remaining,browserEarliest:observation.requestedAt+remaining,browserLatest:observation.receivedAt+remaining};}
  await delay(Math.min(30_000,remaining-target));
 }
 throw new Error('True idle deadline did not approach');
}
async function post(page,path,body,csrf){
 const result=await page.evaluate(async({path,body,csrf})=>{
  const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-WallForge-CSRF':csrf},body:JSON.stringify(body),signal:AbortSignal.timeout(15000)});
  return {status:r.status,body:await r.json()};
 },{path,body,csrf});
 assert.equal(result.status,200,path);
 return result.body;
}
try{
 // Separate real login sessions start nearly together. Waiting is concurrent:
 // one demonstrates Continue, the other expires while a Safe Apply is pending.
 const first=await login();
 await first.page.getByRole('button',{name:'Firewall',exact:true}).click();
 await first.page.getByRole('button',{name:'Add rule',exact:true}).click();
 const form=first.page.getByRole('dialog',{name:'Add rule',exact:true});
 await form.getByLabel('First port',{exact:true}).fill('18672');await form.getByLabel('Last port',{exact:true}).fill('18672');
 const second=await login(), csrf=(await get(second.page,auth+'csrf')).token;
 assert.notEqual(first.initial.instance,second.initial.instance);
 console.log('Both genuine PAM leases ready; observing real 20-minute idle deadline.');
 await first.page.bringToFront();
 await atRemaining(first,123000);
 const warning=first.page.getByRole('dialog',{name:'Your session ends soon.'});
 await warning.waitFor({timeout:15000});
 assert.ok(await warning.evaluate(d=>d.matches(':modal')));
 assert.ok(await first.page.locator('dialog.firewall-dialog').evaluate(d=>d.matches(':modal')));
 assert.equal(first.renewals.length,0);
 await warning.getByRole('button',{name:'Continue session'}).click();
 await warning.waitFor({state:'hidden',timeout:15000});
 assert.ok(await form.evaluate(d=>d.matches(':modal')));
 assert.equal(await form.getByLabel('First port',{exact:true}).inputValue(),'18672');
 assert.equal(await form.getByLabel('Last port',{exact:true}).inputValue(),'18672');
 const extended=await get(first.page,auth+'me');
 assert.equal(first.renewals.length,1);assert.deepEqual(first.authPosts,['login','renew']);assert.deepEqual(first.mutations,[]);
 assert.equal(extended.instance,first.initial.instance);
 assert.equal(extended.absoluteExpiresAtUtc,first.initial.absoluteExpiresAtUtc);
 assert.ok(Date.parse(extended.expiresAtUtc)>Date.parse(first.initial.expiresAtUtc));
 await form.getByRole('button',{name:'Cancel editing'}).click();
 await first.page.getByRole('button',{name:'Overview',exact:true}).click();
 console.log('PASS installed warning over populated native dialog and true Continue: values intact, no host mutation, original absolute cap.');
 // The second session is idle throughout. Use one explicit synthetic test API
 // operation (not trusted UI input, hence no activity renewal) near its actual
 // deadline. The normal installed product receives standard authenticated CSRF.
 await second.page.bringToFront();
 const timing=await atRemaining(second,50000),secondRemaining=timing.remaining,idleDeadline=timing.latest;
 assert.ok(secondRemaining>30000,'Must have sufficient real session time for actual preview/apply');
 // Arm a browser-side DOM observation before any preview/apply or blocking
 // root-console reads. A timestamp captured in Node only after those reads
 // could hide an early transition; the browser records the actual visible
 // sign-in heading against its own monotonic server-roundtrip time bounds.
 await second.page.evaluate(({until})=>{
  const state={at:null};
  if(window.__wfNativeIdleObservation)throw new Error('Duplicate idle observation');
  window.__wfNativeIdleObservation=state;
  const check=()=>{
   if([...document.querySelectorAll('h1')].some(h=>h.textContent.trim()==='Secure sign in'&&h.getClientRects().length>0&&getComputedStyle(h).visibility==='visible')){
    state.at=performance.now();observer.disconnect();clearTimeout(timer);
   }
  };
  const observer=new MutationObserver(check);
  const timer=setTimeout(()=>observer.disconnect(),Math.max(0,until-performance.now()));
  observer.observe(document.documentElement,{subtree:true,childList:true,characterData:true,attributes:true});
  check();
 },{until:timing.browserLatest+20000});
 const oldCookie=(await second.context.cookies(url.href)).find(c=>c.name==='__Host-wallforge-session');
 assert.ok(oldCookie?.value&&oldCookie.secure&&oldCookie.httpOnly&&oldCookie.sameSite==='Strict');
 const before=await readRules(first.page),beforeFiles=fileHashes();
 const rule={family:4,action:'deny',protocol:'tcp',source:'192.0.2.0/24',destination:'198.51.100.0/24',portStart:18673,portEnd:18673};
 const plan=await post(second.page,changes+'preview',{operation:'create',index:null,rule},csrf);
 assert.deepEqual(plan.after,rule);
 const applied=await post(second.page,changes+'apply',{changeId:plan.changeId},csrf);
 assert.equal(applied.pending,true);
 assert.equal(applied.changeId,plan.changeId);
 assert.notDeepEqual(applied.before,applied.after);
 assert.equal(second.renewals.length,0);
 const during=await readRules(first.page);assert.notEqual(during.snapshot,before.snapshot);
 // Do not require one specific CDP response event: a processed HTTP response
 // can be cancelled by the app's teardown before Playwright emits it. Require
 // the actual UI to sign out autonomously, plus server rejection of the exact
 // pre-expiry cookie from a separate certificate-pinned HTTPS read.
 try{
  await second.page.getByRole('heading',{name:'Secure sign in',exact:true}).waitFor({timeout:Math.max(1000,Math.ceil(idleDeadline-performance.now()+20000))});
  const observed=await second.page.evaluate(()=>window.__wfNativeIdleObservation?.at??null);
  assert.ok(typeof observed==='number'&&observed>=timing.browserEarliest&&observed<=timing.browserLatest+20000,'Autonomous visible sign-in timing is outside server-observed real idle deadline bounds');
 }catch(error){
  const view=await second.page.evaluate(()=>({observed:window.__wfNativeIdleObservation?.at??null,headings:[...document.querySelectorAll('h1,h2')].map(e=>e.textContent),account:document.querySelector('.account-expiry')?.textContent??null})).catch(()=>null);
  await delay(Math.max(0,idleDeadline-performance.now()+1000));
  const status=await oldLeaseStatus(oldCookie).catch(()=>null);
  console.error('Idle verification did not settle',JSON.stringify({view,status,authEvents:second.authEvents,renewalCount:second.renewals.length}));
  throw error;
 }
 await delay(Math.max(0,idleDeadline-performance.now()+1000));
 assert.equal(await oldLeaseStatus(oldCookie),401,'Original real idle lease must be authoritatively rejected');
 console.log('PASS autonomous sign-in after actual idle deadline; old lease rejected by separate authoritative TLS read. App response observations:',JSON.stringify(second.authEvents));
 assert.deepEqual(second.mutations,['preview','apply']);assert.equal(second.renewals.length,0);assert.deepEqual(second.authPosts,['login']);
 assert.equal((await get(first.page,changes+'pending')).changeId,plan.changeId,'Safe Apply remains independent of session expiry');
 await second.context.close();
 await first.context.close();
 // ALL browser sessions are closed. Observe only the root-owned pending file
 // from the native VM console, so no HTTP/agent request can trigger recovery.
 const until=Date.now()+120000;let recovered=false;
 while(Date.now()<until){
  try{vmRead('test','!','-e','/var/lib/wallforge-agent/pending.json');recovered=true;break;}
  catch(error){assert.equal(error.status,1,'Out-of-band native pending probe failed');}
  await delay(1000);
 }
 assert.ok(recovered,'Independent host timer did not remove the pending journal');
 assert.equal(fileHashes(),beforeFiles,'Independent root timer restores both exact UFW preimage files before any API read');
 const verifier=await login();
 const restored=await readRules(verifier.page);
 assert.equal(restored.snapshot,before.snapshot);
 const history=await get(verifier.page,changes+'history');
 const records=history.events.filter(e=>e.changeId===plan.changeId);
 assert.equal(records.filter(e=>e.event==='apply-start').length,1);
 assert.equal(records.filter(e=>e.event==='applied-pending').length,1);
 assert.equal(records.filter(e=>e.event==='rolled-back').length,1);
 assert.equal(records.filter(e=>e.event==='confirmed').length,0);
 assert.deepEqual(first.mutations,[]);assert.deepEqual(second.mutations,['preview','apply']);assert.deepEqual(verifier.mutations,[]);
 assert.deepEqual(first.authPosts,['login','renew']);assert.deepEqual(second.authPosts,['login']);assert.deepEqual(verifier.authPosts,['login']);
 await verifier.context.close();
 console.log('PASS genuine 20-minute idle expiration during actual Safe Apply; browser closed, independent host timer, exact snapshot restored, no confirmation or replay.');
}finally{await browser.close();}
