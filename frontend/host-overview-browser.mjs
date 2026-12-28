import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
// Synthetic HTTP contract, actual built Chromium UI. No credentials or host mutations.
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
const root = resolve('dist/wallforge/browser');
const types = {'.html':'text/html','.js':'text/javascript','.css':'text/css'};
const server = createServer(async (req,res)=>{
  try {
    const path = resolve(root,'.'+new URL(req.url,'http://localhost').pathname);
    if(path!==root&&!path.startsWith(root+'/')){res.writeHead(403);res.end();return;}
    const file=path===root?resolve(root,'index.html'):path;
    res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});res.end(await readFile(file));
  } catch {res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try {
 const page=await browser.newPage({viewport:{width:1440,height:900}});
 let calls=0, failed=false, signed=false, scope='container', role='admin';
 await page.route('**/api/**',async route=>{
  const p=new URL(route.request().url()).pathname;
  const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(p.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?authenticationFixture.instance:null});
  if(p.endsWith('/login')){signed=true;authenticationFixture=fixtureSession('fixture-user',role,'docker-writable-lab');return reply(200,authenticationFixture);}
  if(p.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(p.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(p.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
  if(p.endsWith('/overview')){calls++;return failed?reply(503,{}):reply(200,{
    scope,hostName:scope==='native'?'ubuntu-test':null,osName:'Ubuntu 24.04 LTS',osVersion:'24.04',kernel:'6.8.0',architecture:'X64',cgroup:'v2',uptimeSeconds:90060,
    cpu:{logicalCpus:4,quotaCores:null,quotaState:'unlimited',usedCores:0.2},
    memory:{usedBytes:536870912,limitBytes:null,limitState:'unlimited'},
    rootFilesystem:{totalBytes:10737418240,availableBytes:5368709120},observedAtUtc:'2026-12-27T20:00:00Z'});}
  if(p.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});
  if(p.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(p.endsWith('/audit'))return reply(200,[]);
  return reply(404,{});
 });
 const login=async()=>{await page.locator('#loginName').fill('fixture-user');await page.locator('#loginPassword').fill('fixture-password');await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'System information'}).waitFor();};
 await page.goto('http://127.0.0.1:'+server.address().port);
 await login();
 await page.getByText('Ubuntu 24.04 LTS',{exact:true}).waitFor();
 assert.equal(await page.getByText('No explicit limit',{exact:false}).count(),2);
 assert.equal(await page.getByText('512 MiB',{exact:true}).count(),1);
 assert.equal(await page.getByText('0.2 cores',{exact:true}).count(),1);
 await page.getByRole('button',{name:'Refresh system metrics'}).click();
 assert.equal(calls,2);
 failed=true;
 await page.getByRole('button',{name:'Refresh system metrics'}).click();
 await page.getByRole('alert').filter({hasText:'System metrics are temporarily unavailable'}).waitFor();
 assert.equal(await page.getByText('512 MiB',{exact:true}).count(),0);
 failed=false;scope='native';
 await page.getByRole('button',{name:'Refresh system metrics'}).click();
 await page.getByText('Hostname: ubuntu-test').waitFor();
 await page.getByRole('button',{name:'Local users',exact:true}).click();
 await page.getByRole('heading',{name:'Local users',exact:true}).waitFor();
 assert.equal(await page.getByRole('heading',{name:'System information'}).count(),0);
 const away=calls;
 await page.clock.install();
 await page.clock.fastForward(31000);
 assert.equal(calls,away);
 await page.getByRole('button',{name:'Overview',exact:true}).click();
 await page.getByText('Hostname: ubuntu-test').waitFor();
 assert.equal(calls,away+1);
 await page.setViewportSize({width:390,height:844});
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 await page.getByRole('button',{name:'Refresh system metrics'}).focus();
 assert.equal(await page.getByRole('button',{name:'Refresh system metrics'}).evaluate(el=>el===document.activeElement),true);
 await page.getByRole('button',{name:'Sign out'}).click();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 role='viewer';scope='container';await login();
 await page.getByText('Isolated container',{exact:true}).waitFor();
 console.log('PASS actual Chromium: desktop/mobile, refresh, scoped fields, honest failure, teardown, keyboard and viewer');
} finally {await browser.close();await new Promise(r=>server.close(r));}
