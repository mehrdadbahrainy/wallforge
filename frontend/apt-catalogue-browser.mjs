import { fixtureSession, refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
const root=resolve('dist/wallforge/browser');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server=createServer(async(req,res)=>{
  try{const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+'/')){res.writeHead(403);res.end();return;}
    const file=p===root?resolve(root,'index.html'):p;res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});res.end(await readFile(file));
  }catch{res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}: {})});
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}});
 let signed=false,role='admin',mode='docker-lab',queries=0,unexpectedMutation=false;
 const cache='a'.repeat(64),now='2026-12-27T12:00:00Z';
 const item=(name)=>({name,description:'Example package description',installedState:name==='ufw'?'installed':'not-installed',installedVersion:name==='ufw'?'1.0':null,candidateState:'available',candidateVersion:'1.2',installationSupported:['native','docker-writable-lab'].includes(mode)&&name==='ufw',serviceEvidence:name==='ufw'?'installed-package-file-list':'unknown',units:name==='ufw'?['ufw.service']:[],unitsTruncated:false});
 await page.route('**/api/**',async route=>{
  const url=new URL(route.request().url()),path=url.pathname;const reply=(status,json)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(json)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?authenticationFixture.instance:null});
  if(path.endsWith('/login')){signed=true;authenticationFixture=fixtureSession('fixture',role,mode);return reply(200,authenticationFixture);}
  if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(path.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
  if(path.endsWith('/firewall'))return reply(200,{available:false,status:'unknown',rules:[],error:'Test unavailable'});
  if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});
  if(path.endsWith('/audit'))return reply(200,[]);
  if(path.endsWith('/services/inventory'))return reply(503,{error:'No systemd in fixture'});
  if(path.endsWith('/services/packages')){
    queries++;assert.equal(route.request().method(),'GET');assert.equal(url.searchParams.get('limit'),'20');
    if(role!=='admin')return reply(403,{});
    const q=url.searchParams.get('q')??'',after=url.searchParams.get('after');
    if(q==='broken')return reply(503,{error:'Local package catalogue unavailable'});
    if(q==='changed')return reply(409,{error:'Local package metadata changed while paging. Start a new search.',restart:true});
    const items=q==='empty'?[]:q==='ufw'?[item('ufw')]:after?[item('zeta')]:Array.from({length:20},(_,i)=>item('alpha-'+String(i).padStart(2,'0')));
    if(after)assert.equal(url.searchParams.get('cacheVersion'),cache);
    return reply(200,{query:q,limit:20,items,nextCursor:q||after?null:'alpha-19',cacheVersion:cache,indexCount:2,oldestIndexUtc:now,newestIndexUtc:now,observedAtUtc:now,readOnly:true});
  }
  if(route.request().method()!=='GET')unexpectedMutation=true;
  return reply(404,{});
 });
 async function login(){await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('test-only');await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();}
 await page.goto('http://127.0.0.1:'+server.address().port);await login();
 await page.getByRole('button',{name:'Services',exact:true}).click();
 await page.getByRole('heading',{name:'APT package catalogue'}).waitFor();
 assert.equal(queries,0,'No repository lookup merely navigating to services');
 await page.getByRole('button',{name:'Browse packages'}).click();
 const table=page.getByRole('region',{name:'APT package catalogue table'});await table.waitFor();
 assert.equal(await table.getByRole('row').count(),21);
 await page.getByRole('button',{name:'Next',exact:true}).click();await table.getByText('zeta',{exact:true}).waitFor();
 assert.equal(await table.getByRole('row').count(),2);
 assert.equal(await page.getByRole('button',{name:'Next',exact:true}).isEnabled(),false);
 await page.getByRole('button',{name:'Previous',exact:true}).click();await table.getByText('alpha-00',{exact:true}).waitFor();
 async function search(q){await page.getByLabel('Search package name').fill(q);await page.getByRole('button',{name:'Search',exact:true}).click();}
 await search('ufw');await table.getByText('ufw',{exact:true}).waitFor();await table.getByText('ufw.service',{exact:true}).waitFor();
 await table.getByText('Read-only in this environment',{exact:true}).waitFor();
 assert.equal(await table.getByRole('button',{name:'Install',exact:true}).count(),0);
 await search('empty');await page.getByText('No packages match this search/page',{exact:false}).waitFor();assert.equal(await table.count(),0);
 await search('broken');await page.getByRole('alert').filter({hasText:'Local package catalogue unavailable'}).waitFor();assert.equal(await table.count(),0);
 await search('changed');await page.getByText('Local package metadata changed while paging. Start a new search.',{exact:true}).waitFor();
 await page.setViewportSize({width:390,height:844});await search('ufw');await table.getByText('ufw',{exact:true}).waitFor();
 const geometry=await page.evaluate(()=>({document:document.documentElement.scrollWidth,width:innerWidth,table:document.querySelector('.catalogue-table').scrollWidth,region:document.querySelector('.apt-catalogue .table-wrap').clientWidth}));
 assert.ok(geometry.document<=geometry.width+2,'no page overflow on mobile');assert.ok(geometry.table>geometry.region,'wide catalogue stays within its scroll region');
 await page.getByRole('button',{name:'Sign out'}).click();role='viewer';await login();
 assert.equal(await page.getByRole('button',{name:'Services',exact:true}).count(),0);
 await page.getByRole('button',{name:'Sign out'}).click();role='admin';mode='native';await login();await page.getByRole('button',{name:'Services',exact:true}).click();
 await page.getByLabel('Search package name').fill('ufw');await page.getByRole('button',{name:'Browse packages'}).click();
 await table.getByText('Already installed',{exact:true}).waitFor();assert.equal(await table.getByRole('button',{name:'Install',exact:true}).count(),0);
 await page.getByRole('button',{name:'Sign out'}).click();role='admin';mode='docker-writable-lab';await login();await page.getByRole('button',{name:'Services',exact:true}).click();
 await page.getByLabel('Search package name').fill('ufw');await page.getByRole('button',{name:'Browse packages'}).click();await table.getByText('Already installed',{exact:true}).waitFor();assert.equal(await table.getByRole('button',{name:'Install',exact:true}).count(),0);
 assert.equal(unexpectedMutation,false);console.log('PASS production Chromium APT catalogue: lazy browse, bounded pagination, search, installed/evidence, empty/error/cache change, mobile containment, viewer exclusion and no mutation');
 await page.close();
}finally{await browser.close();await new Promise(r=>server.close(r));}
