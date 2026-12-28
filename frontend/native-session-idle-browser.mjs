// Genuine production idle session and independent Safe Apply timer on the
// disposable native CI VM only. No injected clock or shorter product policy.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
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
const get=async(page,path,expected=200)=>{
 const result=await page.evaluate(async p=>{const r=await fetch(p,{cache:'no-store'});return {status:r.status,body:await r.json().catch(()=>null)}},path);
 assert.equal(result.status,expected,path);
 return result.body;
};
const readRules=async page=>{
 for(const ms of [0,300,700]) {
  if(ms)await delay(ms);
  const out=await page.evaluate(async()=>{const r=await fetch('/api/host/firewall/rules',{cache:'no-store'});return {status:r.status,body:await r.json()}});
  if(out.status===200)return out.body;
  assert.equal(out.status,409);assert.equal(out.body.error,'Another firewall request is in progress.');
 }
 throw new Error('Exact read-only contention exhausted');
};
const login=async()=>{
 const context=await browser.newContext({viewport:{width:1280,height:800}});
 const page=await context.newPage(),mutations=[],renewals=[];
 page.on('request',req=>{
  const p=new URL(req.url()).pathname;
  if(req.method()==='POST'&&p.startsWith(changes))mutations.push(p.slice(changes.length));
  if(req.method()==='POST'&&p===auth+'renew')renewals.push(p);
 });
 await page.goto(url.href);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await page.locator('#loginName').fill('wf-browser-admin');await page.locator('#loginPassword').fill(password);
 await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 const initial=await get(page,auth+'me');
 assert.equal(Date.parse(initial.expiresAtUtc)-Date.parse(initial.issuedAtUtc),20*60*1000);
 assert.equal(Date.parse(initial.absoluteExpiresAtUtc)-Date.parse(initial.issuedAtUtc),8*60*60*1000);
 return {context,page,initial,mutations,renewals};
};
async function atRemaining(lease,target){
 const end=Date.now()+21*60*1000;
 while(Date.now()<end){
  const current=await get(lease.page,auth+'me');
  assert.equal(current.instance,lease.initial.instance);
  assert.equal(current.expiresAtUtc,lease.initial.expiresAtUtc,'Passive reads or browser polling must not renew');
  const remaining=Date.parse(current.expiresAtUtc)-Date.parse(current.serverTimeUtc);
  if(remaining<=target){assert.ok(remaining>0);return remaining;}
  await delay(Math.min(30_000,remaining-target));
 }
 throw new Error('True idle deadline did not approach');
}
async function post(page,path,body,csrf){
 const result=await page.evaluate(async({path,body,csrf})=>{
  const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-WallForge-CSRF':csrf},body:JSON.stringify(body)});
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
 assert.equal(first.renewals.length,1);assert.deepEqual(first.mutations,[]);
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
 const secondRemaining=await atRemaining(second,50000);
 assert.ok(secondRemaining>30000,'Must have sufficient real session time for actual preview/apply');
 const before=await readRules(first.page),beforeFiles=fileHashes();
 const rule={family:4,action:'deny',protocol:'tcp',source:'192.0.2.0/24',destination:'198.51.100.0/24',portStart:18673,portEnd:18673};
 const plan=await post(second.page,changes+'preview',{operation:'create',index:null,rule},csrf);
 assert.deepEqual(plan.after,rule);
 const rejected=second.page.waitForResponse(r=>new URL(r.url()).pathname===auth+'me'&&r.status()===401,{timeout:85000});
 const applied=await post(second.page,changes+'apply',{changeId:plan.changeId},csrf);
 assert.equal(applied.pending,true);
 assert.equal(applied.changeId,plan.changeId);
 assert.notDeepEqual(applied.before,applied.after);
 assert.equal(second.renewals.length,0);
 const during=await readRules(first.page);assert.notEqual(during.snapshot,before.snapshot);
 await rejected;await second.page.getByRole('heading',{name:'Secure sign in'}).waitFor({timeout:10000});
 assert.deepEqual(second.mutations,['preview','apply']);assert.equal(second.renewals.length,0);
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
 await verifier.context.close();
 console.log('PASS genuine 20-minute idle expiration during actual Safe Apply; browser closed, independent host timer, exact snapshot restored, no confirmation or replay.');
}finally{await browser.close();}
