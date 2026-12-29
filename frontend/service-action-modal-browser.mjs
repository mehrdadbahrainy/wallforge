// Built Chromium, deterministic HTTP fixtures only; no real service or package mutations.
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
const root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server=createServer(async(req,res)=>{try{const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+'/')){res.writeHead(403);res.end();return;}const f=p===root?resolve(root,'index.html'):p;const bytes=await readFile(f);res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(bytes);}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:900}});let auth,signed=false,mode='native',role='admin',result='success',release,posts=[];
 const units=Array.from({length:149},(_,i)=>({unit:`fixture-${String(i).padStart(3,'0')}.service`,load:'loaded',active:'active',sub:'running',boot:'enabled',actions:[]}));
 units.push({unit:'nginx.service',load:'loaded',active:'active',sub:'running',boot:'enabled',actions:['start','stop','restart','enable','disable']});
 const catalog=[{package:'ufw',unit:'ufw.service',installed:'(none)',candidate:'1.0',job:['inactive','success'],metadataState:'ready'},{package:'nginx',unit:'nginx.service',installed:'1.0',candidate:'1.0',job:['inactive','success'],metadataState:'ready'}];
 await page.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname,reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?auth.instance:null});
  if(path.endsWith('/login')){signed=true;auth=fixtureSession('fixture',role,mode);return reply(200,auth);}
  if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(auth));if(path.endsWith('/renew'))return reply(200,auth=renewFixtureSession(auth));
  if(path.endsWith('/services/inventory'))return reply(200,{units:mode==='native'?units:units.map(u=>({...u,actions:[]})),catalog,readOnly:mode!=='native'});
  if(path.endsWith('/packages/job'))return reply(200,{jobId:null,state:'none',changes:[],startedAtUtc:null,finishedAtUtc:null,error:null});
  if(path.endsWith('/services/action')){
    assert.equal(route.request().headers()['x-wallforge-csrf'],'fixture-token');
    posts.push(route.request().postDataJSON());assert.equal(posts.at(-1).acknowledged,true);
    if(result==='slow-error'){await new Promise(r=>release=r);return reply(503,{error:'Fixture result uncertain'});}
    return reply(200,{accepted:true});
  }
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(200,[]);
  return reply(404,{});
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const stop=()=>page.getByRole('row').filter({hasText:'nginx.service'}).getByRole('button',{name:'stop',exact:true});
 const dialog=page.getByRole('dialog',{name:/Confirm (stop|install):/});
 const visible=async()=>{await dialog.waitFor();assert.ok(await dialog.evaluate(e=>{const r=e.getBoundingClientRect();return e.matches(':modal')&&r.top>=0&&r.left>=0&&r.right<=innerWidth+1&&r.bottom<=innerHeight+1;}));};
 const login=async()=>{await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();};
 const services=async()=>{await button('Services').click();await page.getByText('150 of 150 units',{exact:true}).waitFor();};
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await services();
 await stop().scrollIntoViewIfNeeded();const before=await page.locator('main.content').evaluate(e=>e.scrollTop);assert.ok(before>1000);
 await stop().focus();await stop().press('Enter');await visible();await dialog.getByRole('heading',{name:'Confirm stop: nginx.service'}).waitFor();
 assert.equal(posts.length,0);assert.equal(await dialog.getByRole('button',{name:'Apply service operation'}).isEnabled(),false);
 await page.waitForFunction(()=>document.activeElement?.getAttribute('aria-label')==='Close service action');
 assert.equal(await page.locator('main.content').evaluate(e=>e.scrollTop),before);
 for(let i=0;i<8;i++){await page.keyboard.press('Tab');assert.equal(await dialog.evaluate(e=>e.contains(document.activeElement)),true);}
 for(let i=0;i<8;i++){await page.keyboard.press('Shift+Tab');assert.equal(await dialog.evaluate(e=>e.contains(document.activeElement)),true);}
 await page.keyboard.press('Escape');await dialog.waitFor({state:'hidden'});await page.waitForFunction(()=>document.activeElement?.getAttribute('data-action')==='stop');assert.equal(posts.length,0);
 await stop().click();await visible();
 for(const width of [390,320]){await page.setViewportSize({width,height:700});await visible();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));assert.ok(await dialog.getByRole('button',{name:'Apply service operation'}).evaluate(e=>e.getBoundingClientRect().bottom<=innerHeight+1));}
 await page.setViewportSize({width:1440,height:900});await dialog.getByRole('button',{name:'Cancel'}).click();await dialog.waitFor({state:'hidden'});assert.equal(posts.length,0);
 result='slow-error';await stop().click();await visible();await dialog.getByLabel('I understand and approve this operation.').check();await dialog.getByRole('button',{name:'Apply service operation'}).click();while(!release)await new Promise(r=>setTimeout(r,10));
 await dialog.getByText('Submitting this operation. Wait for the result.',{exact:true}).waitFor();await page.waitForFunction(()=>Array.from(document.querySelectorAll('dialog[open] button')).some(b=>b.textContent.trim()==='Apply service operation'&&b.disabled));await page.keyboard.press('Escape');assert.equal(await dialog.isVisible(),true);assert.equal(await dialog.getByRole('button',{name:'Apply service operation'}).isEnabled(),false);
 release();await dialog.getByRole('alert').filter({hasText:'Fixture result uncertain'}).waitFor();assert.equal(posts.length,1);assert.deepEqual(posts[0],{unit:'nginx.service',action:'stop',acknowledged:true});assert.equal(await dialog.getByRole('button',{name:'Apply service operation'}).isEnabled(),false);
 await dialog.getByRole('button',{name:'Cancel'}).click();await dialog.waitFor({state:'hidden'});assert.equal(await stop().isEnabled(),false);await button('Refresh services').click();await stop().waitFor();await page.waitForFunction(()=>!document.querySelector('[data-action="stop"]')?.disabled);
 result='success';await stop().click();await visible();await dialog.getByLabel('I understand and approve this operation.').check();await dialog.getByRole('button',{name:'Apply service operation'}).click();await dialog.waitFor({state:'hidden'});await page.getByText('Operation accepted. Verify resulting service or package state.').waitFor();assert.equal(posts.length,2);
 await button('Install UFW').click();await visible();await dialog.getByRole('heading',{name:'Confirm install: ufw'}).waitFor();await dialog.getByText(/This fixed, named initial installation/).waitFor();assert.equal(await dialog.getByRole('button',{name:'Confirm initial installation'}).isEnabled(),false);await dialog.getByLabel('I understand and approve this operation.').check();await dialog.getByRole('button',{name:'Confirm initial installation'}).click();await dialog.waitFor({state:'hidden'});assert.deepEqual(posts.at(-1),{unit:'ufw',action:'install',acknowledged:true});assert.equal(posts.length,3);
 await button('Sign out').click();mode='docker-lab';await login();await services();assert.equal(await button('Install UFW').count(),0);assert.equal(await stop().count(),0);
 await button('Sign out').click();role='viewer';await login();assert.equal(await button('Services').count(),0);
 console.log('PASS service action modal: 150 units deep scroll, immediate top layer, focus trap/return, Escape/cancel, 320/390px, uncertain result no replay, fixed install acknowledgement, role/mode');
}finally{await browser.close();await new Promise(r=>server.close(r));}
