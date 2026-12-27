import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import {fixtureSession,refreshFixtureClock} from './session-test-fixture.mjs';
const root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const server=createServer(async(req,res)=>{
 try{const file=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(file!==root&&!file.startsWith(root+'/'))throw Error('outside');const path=file===root?resolve(root,'index.html'):file;res.writeHead(200,{'Content-Type':types[extname(path)]||'application/octet-stream'});res.end(await readFile(path));}catch{res.end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try{
 const ctx=await browser.newContext();
 let signed=false,session,remaining=4000,denyHost=false,offlineHost=false,forbidHost=false,loginCount=0,logoutCount=0;
 const url='http://127.0.0.1:'+server.address().port;
 await ctx.route('**/api/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture-only'});
  if(path.endsWith('/login')){loginCount++;signed=true;session=fixtureSession('fixture','admin','native',remaining);return reply(200,session);}
  if(path.endsWith('/logout')){logoutCount++;signed=false;return route.fulfill({status:204});}
  if(!signed||Date.now()>=Date.parse(session.expiresAtUtc))return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(session));
  if(denyHost)return reply(401,{});
  if(offlineHost)return route.abort();
  if(forbidHost)return reply(403,{});
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(200,[]);
  return reply(404,{});
 });
 const page=await ctx.newPage(); await page.goto(url);
 const login=async p=>{await p.getByRole('heading',{name:'Secure sign in'}).waitFor();await p.locator('#loginName').fill('fixture');await p.locator('#loginPassword').fill('test-only');await p.getByRole('button',{name:'Sign in'}).click();await p.getByRole('heading',{name:'Overview',exact:true}).waitFor();};
 await login(page);
 await page.getByText('Your session ends soon.',{exact:false}).waitFor();
 await page.locator('.account-expiry').filter({hasText:'Expires in'}).waitFor();
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor({timeout:10000});
 assert.equal(await page.locator('.workspace').count(),0);
 assert.equal(loginCount,1);console.log('PASS announced deadline automatically returns to login without reload/renewal');
 remaining=120000;await login(page);
 forbidHost=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await page.getByText('Some host information could not be loaded.').waitFor();
 assert.equal(await page.getByRole('heading',{name:'Overview',exact:true}).count(),1);
 forbidHost=false;offlineHost=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await page.getByRole('heading',{name:'Session verification required'}).waitFor();
 assert.equal(await page.locator('.workspace').count(),0);
 offlineHost=false;await page.getByRole('button',{name:'Retry session check'}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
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
 await ctx.close();
}finally{await browser.close();await new Promise(r=>server.close(r));}
