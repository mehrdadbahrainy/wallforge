import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {ruleSnapshot} from './firewall-fixture.mjs';
const root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{
 try{const file=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(file!==root&&!file.startsWith(root+'/'))throw Error('outside');const path=file===root?resolve(root,'index.html'):file;res.writeHead(200,{'Content-Type':types[extname(path)]||'application/octet-stream'});res.end(await readFile(path));}catch{res.end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const ctx=await browser.newContext();
 let signed=false,session,remaining=4000,denyHost=false,offlineHost=false,forbidHost=false,loginCount=0,logoutCount=0,staleLogoutCount=0,renewCount=0,mutationCount=0,holdMe=false,held=null,badAuthCsrf=false;
 const url='http://127.0.0.1:'+server.address().port;
 await ctx.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return signed&&badAuthCsrf?reply(503,{}):reply(200,{token:signed?'fixture-only':'anonymous-fixture',instance:signed?session.instance:null});
  if(path.endsWith('/login')){assert.equal(route.request().headers()['x-wallforge-csrf'],signed?'fixture-only':'anonymous-fixture');loginCount++;signed=true;session=fixtureSession('fixture','admin','native',remaining);return reply(200,session);}
  if(path.endsWith('/logout')){assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-only');if(route.request().postDataJSON().instance!==session.instance){staleLogoutCount++;return reply(401,{});}logoutCount++;signed=false;return route.fulfill({status:204});}
  if(!signed||Date.now()>=Date.parse(session.expiresAtUtc))return reply(401,{});
  if(path.endsWith('/me')){
    if(holdMe&&route.request().frame().page()===page){holdMe=false;held={route,old:refreshFixtureClock(session)};return;}
    return reply(200,refreshFixtureClock(session));
  }
  if(path.endsWith('/renew')){assert.equal(route.request().method(),'POST');assert.equal(route.request().postDataJSON().instance,session.instance);assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-only');renewCount++;return reply(200,session=renewFixtureSession(session));}
  if(denyHost)return reply(401,{});
  if(offlineHost)return route.abort();
  if(forbidHost)return reply(403,{});
  if(path.endsWith('/firewall/rules'))return reply(200,ruleSnapshot([]));
  if(path.endsWith('/changes/pending'))return reply(200,{pending:false});
  if(path.includes('/changes/')){mutationCount++;return reply(409,{error:'No mutation expected'});}
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(200,[]);
  return reply(404,{});
 });
 const page=await ctx.newPage();page.on('pageerror',e=>console.error('session UI error',e.message)); await page.goto(url);
 const login=async p=>{await p.getByRole('heading',{name:'Secure sign in'}).waitFor();await p.locator('#loginName').fill('fixture');await p.locator('#loginPassword').fill('test-only');await p.getByRole('button',{name:'Sign in'}).click();await p.getByRole('heading',{name:'Overview',exact:true}).waitFor();};
 await login(page);
 console.log('Initial warning state',await page.locator('dialog.session-dialog').evaluate(d=>({open:d.open,style:getComputedStyle(d).display,modal:d.matches(':modal'),header:document.querySelector('.account-expiry')?.textContent,warning:document.querySelector('.account-expiry')?.className})));
 await page.getByText('Your session ends soon.',{exact:false}).waitFor();
 await page.locator('.account-expiry').filter({hasText:'Expires in'}).waitFor();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor({timeout:10000});
 assert.equal(await page.locator('.workspace').count(),0);
 assert.equal(loginCount,1);assert.equal(renewCount,0);console.log('PASS announced deadline automatically returns to login without reload/renewal');
 remaining=136000;await login(page);
 const another=await ctx.newPage();await another.goto(url);await another.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 const open=async(p,port)=>{
  await p.getByRole('button',{name:'Firewall',exact:true}).click();
  await p.getByRole('button',{name:'Add rule',exact:true}).click();
  const dialog=p.getByRole('dialog',{name:'Add rule',exact:true});
  await dialog.getByLabel('First port',{exact:true}).fill(port);
  await dialog.getByLabel('Last port',{exact:true}).fill(port);
  return dialog;
 };
 const form=await open(page,'18011'),otherForm=await open(another,'18012');
 holdMe=true;await page.bringToFront();
 const warning=page.getByRole('dialog',{name:'Your session ends soon.'});
 await warning.waitFor({timeout:25000});
 assert.ok(await warning.evaluate(d=>d.matches(':modal')));
 await another.bringToFront();
 await another.getByRole('dialog',{name:'Your session ends soon.'}).waitFor({timeout:15000});
 assert.ok(await another.locator('dialog.session-dialog').evaluate(d=>d.matches(':modal')));
 await page.bringToFront();
 assert.ok(held,'Periodic /me must actually be in flight before Continue');
 await warning.getByRole('button',{name:'Continue session'}).click();
 await warning.waitFor({state:'hidden'});
 // Exaggerate the old GET/new-clock race; the stale shorter lease observation
 // must never clear the current populated dialog or extend its deadline.
 await held.route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(refreshFixtureClock(held.old))});
 await new Promise(r=>setTimeout(r,150));
 await another.getByRole('dialog',{name:'Your session ends soon.'}).waitFor({state:'hidden',timeout:10000});
 for(const [dialog,port] of [[form,'18011'],[otherForm,'18012']]){
   assert.ok(await dialog.evaluate(d=>d.matches(':modal')));
   assert.equal(await dialog.getByLabel('First port',{exact:true}).inputValue(),port);
   assert.equal(await dialog.getByLabel('Last port',{exact:true}).inputValue(),port);
 }
 assert.equal(renewCount,1);assert.equal(mutationCount,0);
 await form.getByRole('button',{name:'Cancel editing'}).click();await another.close();
 console.log('PASS warning is native top layer; Continue preserves local and cross-tab unapplied drafts despite delayed shorter GET, no mutation');
 // Give the real client throttle time to elapse, observing passive polling.
 await new Promise(r=>setTimeout(r,31000));
 assert.equal(renewCount,1);
 await page.evaluate(()=>{document.dispatchEvent(new KeyboardEvent('keydown',{key:'a'}));document.dispatchEvent(new WheelEvent('wheel',{deltaY:30}));window.dispatchEvent(new Event('focus'));});
 await new Promise(r=>setTimeout(r,300));
 assert.equal(renewCount,1);
 const renewal=page.waitForResponse(r=>r.url().endsWith('/api/auth/renew')&&r.status()===200);
 await page.getByRole('button',{name:'Overview',exact:true}).click();await renewal;
 assert.equal(renewCount,2);
 for(let i=0;i<5;i++)await page.getByRole('button',{name:'Overview',exact:true}).click();
 assert.equal(renewCount,2);assert.equal(mutationCount,0);
 console.log('PASS passive polling/focus/synthetic input never renews; trusted click renews once per bounded interval');
 forbidHost=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await page.getByText('Some host information could not be loaded.').waitFor();
 assert.equal(await page.getByRole('heading',{name:'Overview',exact:true}).count(),1);
 forbidHost=false;offlineHost=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await page.getByRole('heading',{name:'Session verification required'}).waitFor();
 assert.equal(await page.locator('.workspace').count(),0);
 offlineHost=false;await page.getByRole('button',{name:'Retry session check'}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Refresh'&&!b.disabled));
 console.log('PASS 403 preserves session; network failure locks and authoritative retry restores');
 denyHost=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 assert.equal(await page.locator('.workspace').count(),0);denyHost=false;
 await login(page);const second=await ctx.newPage();await second.goto(url);await second.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Sign out'}).click();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await second.getByRole('heading',{name:'Secure sign in'}).waitFor({timeout:6000});
 assert.equal(logoutCount,1); assert.equal(loginCount,3);
 console.log('PASS API 401 and multi-tab logout clear protected view; no login or logout replay');
 await second.close();
 // Fresh login is successful, but the post-login identity-bound CSRF read is
 // unavailable. No old anonymous token may be reused and controls stay locked.
 badAuthCsrf=true;remaining=130000;
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('test-only');
 await page.getByRole('button',{name:'Sign in'}).click();
 await page.getByRole('heading',{name:'Session verification required'}).waitFor();
 assert.equal(await page.locator('.workspace').count(),0);assert.equal(renewCount,2);
 badAuthCsrf=false;
 await page.getByRole('button',{name:'Retry session check'}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 const recoveredWarning=page.getByRole('dialog',{name:'Your session ends soon.'});
 await recoveredWarning.waitFor({timeout:20000});
 await recoveredWarning.getByRole('button',{name:'Continue session'}).click();
 await recoveredWarning.waitFor({state:'hidden'});assert.equal(renewCount,3);
 await page.getByRole('button',{name:'Sign out'}).click();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 assert.equal(logoutCount,2);assert.equal(loginCount,4);assert.equal(mutationCount,0);
 console.log('PASS failed post-login identity CSRF refresh locks controls; fresh token recovery, renewal and logout succeed without anonymous token reuse');
 // Invisible cross-tab cookie replacement while this tab is locked and has
 // no token. The refreshed token belongs to the replacement, not the old
 // UI lease. Neither renewal nor logout may operate on the replacement.
 remaining=180000;await login(page);
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Refresh'&&!b.disabled));
 offlineHost=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await page.getByRole('heading',{name:'Session verification required'}).waitFor();
 offlineHost=false;session=fixtureSession('replacement','admin','native'); // no BroadcastChannel hint
 await page.getByRole('button',{name:'Sign out'}).click();
 await page.getByText('Sign out could not be confirmed. Please try again.').waitFor();
 assert.equal(logoutCount,2);assert.equal(renewCount,3);assert.equal(signed,true);
 await page.getByRole('button',{name:'Retry session check'}).click();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 assert.equal(signed,true);assert.equal(session.userName,'replacement');
 console.log('PASS stale tab rejects replacement-cookie CSRF and leaves the unseen other lease alive');
 // Cached old token reaches the server and is rejected. No successful logout
 // occurred, so the valid replacement tab must not receive a change hint.
 remaining=180000;await login(page);
 session=fixtureSession('replacement','admin','native');
 const replacementTab=await ctx.newPage();await replacementTab.goto(url);
 await replacementTab.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 const replacementDraft=await open(replacementTab,'18013');
 await page.getByRole('button',{name:'Sign out'}).click();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await new Promise(r=>setTimeout(r,300));
 assert.equal(staleLogoutCount,1);assert.equal(logoutCount,2);assert.equal(signed,true);
 assert.ok(await replacementDraft.evaluate(d=>d.matches(':modal')));
 assert.equal(await replacementDraft.getByLabel('First port',{exact:true}).inputValue(),'18013');
 assert.equal(await replacementDraft.getByLabel('Last port',{exact:true}).inputValue(),'18013');
 console.log('PASS stale logout 401 sends no change hint and preserves replacement tab draft');



 await ctx.close();
}finally{await browser.close();await new Promise(r=>server.close(r));}
