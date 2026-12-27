import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';

const root = resolve('dist/wallforge/browser');
const types = {'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server = createServer(async (req,res)=>{
  try {
    const path = resolve(root, '.' + new URL(req.url,'http://localhost').pathname);
    if (!path.startsWith(root+'/') && path!==root) {res.writeHead(403);res.end();return;}
    const file=path===root?resolve(root,'index.html'):path;
    res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});
    res.end(await readFile(file));
  } catch {res.end(); }
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true});
try {
  for (const role of ['admin','viewer']) {
    const page=await browser.newPage({viewport:{width:1280,height:800}});
    let signed=false, mode='active', audits=0, deny=false;
    await page.route('**/api/**',async route=>{
      const path=new URL(route.request().url()).pathname;
      const reply=(status,json)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(json)});
      if(path.endsWith('/csrf'))return reply(200,{token:'fixture-token'});
      if(path.endsWith('/login')){if(deny)return reply(401,{});signed=true;return reply(200,{userName:'fixture',role});}
      if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
      if(!signed)return reply(401,{});
      if(path.endsWith('/me'))return reply(200,{userName:'fixture',role});
      if(path.endsWith('/firewall'))return reply(200,{available:mode!=='unavailable',status:mode,rules:mode==='active'?['443/tcp (v6)']:[],error:mode==='unavailable'?'Test unavailable':null});
      if(path.endsWith('/users'))return reply(200,{users:[{userName:'fixture',uid:1001,gid:1001,home:'/home/fixture',shell:'/bin/bash',systemAccount:false},{userName:'daemon',uid:1,gid:1,home:'/usr/sbin',shell:'/usr/sbin/nologin',systemAccount:true}],groups:[{name:'fixture',gid:1001,members:['fixture']},{name:'empty',gid:1002,members:[]}]});
      if(path.endsWith('/audit')){audits++;return reply(role==='admin'?200:403,[{when:'now',event:'login',actor:'fixture'}]);}
      return reply(404,{});
    });
    await page.goto('http://127.0.0.1:'+server.address().port);
    await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
    await page.locator('#loginName').fill('fixture'); await page.locator('#loginPassword').fill('test-only');
    deny=true; await page.getByRole('button',{name:'Sign in'}).click(); await page.getByRole('alert').waitFor();
    deny=false; await page.locator('#loginPassword').fill('test-only'); await page.getByRole('button',{name:'Sign in'}).click();
    await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
    await page.getByRole('button',{name:'Firewall',exact:true}).click();
    await page.getByText('443/tcp (v6)',{exact:true}).waitFor();
    mode='inactive'; await page.getByRole('button',{name:'Refresh'}).click(); await page.getByText('No numbered UFW rules found.').waitFor();
    mode='unavailable'; await page.getByRole('button',{name:'Refresh'}).click(); await page.getByText('Test unavailable').waitFor();
    await page.getByRole('button',{name:'Local users'}).click(); await page.getByText('Human',{exact:true}).waitFor(); await page.getByText('System',{exact:true}).waitFor();
    if(role==='admin'){await page.getByRole('button',{name:'Activity'}).click();await page.getByRole('heading',{name:/Recent events/}).waitFor();assert.ok(audits>0);}
    else {assert.equal(await page.getByRole('button',{name:'Activity'}).count(),0);assert.equal(audits,0);}
    await page.setViewportSize({width:390,height:844});
    await page.getByRole('button',{name:'Overview'}).click(); await page.getByText(role==='admin'?'Firewall Safe Apply':'Read-only mode',{exact:true}).waitFor();
    await page.getByRole('button',{name:'Sign out'}).click(); await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
    await page.close(); console.log('PASS browser UI: '+role);
  }
} finally {await browser.close(); await new Promise(r=>server.close(r));}
