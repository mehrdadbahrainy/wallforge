// Built Chromium with deterministic read-only broker responses; no actual mutations.
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
const root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json','.ico':'image/x-icon'};
const server=createServer(async(req,res)=>{try{
 const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);
 if(p!==root&&!p.startsWith(root+'/')){res.writeHead(403);res.end();return;}
 const f=p===root?resolve(root,'index.html'):p,bytes=await readFile(f);
 res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(bytes);
}catch{if(!res.headersSent)res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const page=await browser.newPage({viewport:{width:1440,height:900}});let auth,signed=false,mode='busy',reads=0,remaining=2,nonAuthPosts=0;
 const known='Another firewall request is in progress.';
 await page.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname,reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture-only',instance:signed?auth.instance:null});
  if(path.endsWith('/login')){signed=true;auth=fixtureSession('fixture','admin','native');return reply(200,auth);}
  if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(auth));if(path.endsWith('/renew'))return reply(200,auth=renewFixtureSession(auth));
  if(route.request().method()!=='GET'){nonAuthPosts++;return reply(403,{});}
  if(path.endsWith('/firewall/changes/history')){reads++;
    if(mode==='unknown')return reply(409,{error:'Unrelated conflict'});
    if(mode==='busy'&&remaining-->0)return reply(409,{error:known});
    return reply(200,{events:[{whenUtc:'2026-12-27T00:00:00Z',event:'rolled-back',actor:'fixture',changeId:'fixture-only'}]});
  }
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(200,[]);
  return reply(404,{});
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const activity=async()=>{await button('Activity').click();await page.getByRole('heading',{name:'Persistent firewall audit'}).waitFor();};
 const overview=async()=>{await button('Overview').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();};
 const row=page.getByRole('row').filter({hasText:'rolled-back'});
 await page.goto('http://127.0.0.1:'+server.address().port);await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await activity();await row.waitFor();assert.equal(reads,3,'Two known-busy 409 retries then automatic success without Refresh.');
 mode='unknown';let before=reads;await button('Refresh firewall audit').click();await page.getByText('Persistent firewall audit unavailable in this environment.').waitFor();await page.waitForTimeout(1100);assert.equal(reads-before,1,'Unknown conflict must not retry.');
 mode='busy';remaining=3;before=reads;await button('Refresh firewall audit').click();await page.getByText('Firewall audit is temporarily busy. Refresh firewall audit to retry.').waitFor();assert.equal(reads-before,3,'Known busy retries are bounded, explicit refresh remains.');
 remaining=0;await button('Refresh firewall audit').click();await row.waitFor();
 await overview();mode='busy';remaining=3;before=reads;let first=page.waitForResponse(r=>r.url().endsWith('/firewall/changes/history')&&r.status()===409);await button('Activity').click();await first;await overview();await page.waitForTimeout(1200);assert.equal(reads-before,1,'Navigation cancels retry timer.');
 mode='busy';remaining=3;before=reads;first=page.waitForResponse(r=>r.url().endsWith('/firewall/changes/history')&&r.status()===409);await button('Activity').click();await first;await button('Sign out').click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.waitForTimeout(1200);assert.equal(reads-before,1,'Signout tears down the audit read/retry.');assert.equal(nonAuthPosts,0);
 console.log('PASS Activity exact read-only busy 409 automatic recovery, bounded exhaustion, unrelated conflict no retry, navigation/signout cancel and no mutations');
}finally{await browser.close();await new Promise(r=>server.close(r));}
