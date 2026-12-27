// Actual production Angular Chromium, deterministic native inventory contract only.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
const root=resolve('dist/wallforge/browser');const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server=createServer(async(req,res)=>{try{const file=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(file!==root&&!file.startsWith(root+'/')){res.writeHead(403);return res.end();}const path=file===root?resolve(root,'index.html'):file;res.writeHead(200,{'Content-Type':types[extname(path)]||'application/octet-stream'});res.end(await readFile(path));}catch{res.writeHead(404);res.end();}});await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});let page;
try{
 page=await browser.newPage({viewport:{width:1280,height:800}});let signed=false,state='retryable',mutation=0;
 await page.route('**/api/**',route=>{const p=new URL(route.request().url()).pathname;const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(p.endsWith('/csrf'))return reply(200,{token:'fixture'});
  if(p.endsWith('/login')){signed=true;return reply(200,{userName:'fixture',role:'admin',mode:'native'});}
  if(!signed)return reply(401,{});
  if(p.endsWith('/me'))return reply(200,{userName:'fixture',role:'admin',mode:'native'});
  if(p.endsWith('/services/inventory'))return reply(200,{units:[{unit:'nginx.service',boot:'enabled',load:'loaded',active:'active',sub:'running',actions:['start']}],catalog:[{package:'nginx',unit:'nginx.service',installed:state==='ready'?'(none)':'unknown',candidate:state==='ready'?'1.24.0-2':'unknown',job:state==='retryable'?['activating','success']:['inactive','success'],metadataState:state}]});
  if(p.endsWith('/packages/job'))return reply(200,{jobId:null,state:'none',changes:[],startedAtUtc:null,finishedAtUtc:null,error:null});
  if(p.endsWith('/services/action')){mutation++;return reply(409,{});}
  if(p.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});if(p.endsWith('/users'))return reply(200,{users:[],groups:[]});if(p.endsWith('/audit'))return reply(200,[]);if(p.endsWith('/changes/pending'))return reply(200,{pending:false});return reply(200,{});
 });
 await page.goto('http://127.0.0.1:'+server.address().port);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Services',exact:true}).click();
 const table=page.getByRole('region',{name:'Selected packages table'});const units=page.getByRole('region',{name:'Installed service units table'});
 await table.getByText('Package metadata is temporarily unavailable. Refresh after the package operation.',{exact:true}).waitFor();await units.getByText('nginx.service',{exact:true}).waitFor();const cells=table.getByRole('row').filter({has:page.getByText('nginx',{exact:true})}).getByRole('cell');assert.equal((await cells.nth(1).textContent()).trim(),'unknown');assert.match((await cells.nth(2).textContent()).trim(),/^unknown/);assert.equal(await table.getByRole('button',{name:'Preview install',exact:true}).count(),0);assert.equal(await page.getByText(/Host firewall command failed/).count(),0);
 state='unavailable';await page.getByRole('button',{name:'Refresh services'}).click();await table.getByText('Package metadata unavailable. Inspect local APT.',{exact:true}).waitFor();await units.getByText('nginx.service',{exact:true}).waitFor();assert.equal(await table.getByRole('button',{name:'Preview install',exact:true}).count(),0);
 state='ready';await page.getByRole('button',{name:'Refresh services'}).click();await table.getByText('1.24.0-2',{exact:true}).waitFor();await table.getByRole('button',{name:'Preview install',exact:true}).waitFor();assert.equal(await table.getByRole('button',{name:'Preview install',exact:true}).isEnabled(),true);assert.equal(await table.getByText(/metadata unavailable/).count(),0);assert.equal(mutation,0);
 console.log('PASS selected-package APT transient/permanent metadata errors preserve installed service inventory, disable install and recover on explicit refresh');
}finally{await page?.close();await browser.close();await new Promise(r=>server.close(r));}
