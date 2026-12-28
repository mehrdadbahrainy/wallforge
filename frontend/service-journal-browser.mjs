import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
// Actual production Chromium over deterministic synthetic selected journal and long inventory.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
const root=resolve('dist/wallforge/browser'),output=resolve('journal-ux-evidence');
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server=createServer(async(req,res)=>{try{const p=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(p!==root&&!p.startsWith(root+'/')){res.writeHead(403);res.end();return;}const f=p===root?resolve(root,'index.html'):p;res.writeHead(200,{'Content-Type':types[extname(f)]||'application/octet-stream'});res.end(await readFile(f));}catch{res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});await mkdir(output,{recursive:true});
try{
 const page=await browser.newPage({viewport:{width:1440,height:900},timezoneId:'Asia/Tehran',locale:'en-US'});let signed=false,role='admin',mode='native',journalMode='full',requests=[],mutation=0,slow=null;
 const units=Array.from({length:150},(_,i)=>({unit:`fixture-${i}.service`,load:'loaded',active:'active',sub:'running',boot:'enabled',actions:[]}));
 const catalog=[['ufw','ufw.service'],['openssh-server','ssh.service'],['nginx','nginx.service'],['fixture-unsafe','fixture-arbitrary.service']].map(([packageName,unit])=>({package:packageName,unit,installed:'1.0',candidate:'1.0',job:['inactive','success'],metadataState:'ready'}));
 const entries=unit=>Array.from({length:50},(_,i)=>({timestamp:i===0?'1798380000123456':i===1?'invalid':'1798380001000000',message:i===0?`Unique ${unit} STARTED`:i===2?'<img src=x onerror=alert(1)> '+('long-word'.repeat(100)): `${unit} fixture entry ${i}`}));
 await page.route('**/api/**',async route=>{
  const url=new URL(route.request().url()),path=url.pathname,method=route.request().method(),reply=(status,json)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(json)});
  if(path.endsWith('/csrf'))return reply(200,{token:'fixture',instance:signed?authenticationFixture.instance:null});
  if(path.endsWith('/login')){signed=true;authenticationFixture=fixtureSession('fixture',role,mode);return reply(200,authenticationFixture);}
  if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(path.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(path.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
  if(path.endsWith('/services/inventory'))return reply(200,{readOnly:mode==='docker-lab',units,catalog});
  if(path.endsWith('/packages/job'))return reply(200,{jobId:null,state:'none',changes:[],startedAtUtc:null,finishedAtUtc:null,error:null});
  if(path.endsWith('/services/logs')){
   assert.equal(method,'GET');const unit=url.searchParams.get('unit');assert.ok(['ufw.service','ssh.service','nginx.service'].includes(unit));assert.equal(role,'admin');assert.notEqual(mode,'docker-lab');requests.push(unit);const selected=journalMode;
   if(selected==='slow'){await new Promise(r=>slow=r);return reply(200,{entries:entries(unit)}).catch(()=>{});}
   if(selected==='error')return reply(503,{error:'Journal temporarily unavailable'});
   if(selected==='empty')return reply(200,{entries:[]});
   if(selected==='oversize')return reply(200,{entries:[...entries(unit),{timestamp:'1',message:'unexpected extra entry'}]});
   return reply(200,{entries:entries(unit)});
  }
  if(path.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules:[],error:null});if(path.endsWith('/users'))return reply(200,{users:[],groups:[]});if(path.endsWith('/audit'))return reply(200,[]);if(path.endsWith('/changes/pending'))return reply(200,{pending:false});
  if(method!=='GET')mutation++;return reply(404,{});
 });
 const button=name=>page.getByRole('button',{name,exact:true});const trigger=unit=>button('Logs: '+unit);const dialog=page.getByRole('dialog',{name:/Recent journal:/});
 const close=()=>dialog.getByRole('button',{name:'Close',exact:true});
 async function login(){await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.locator('#loginName').fill('fixture');await page.locator('#loginPassword').fill('fixture-only');await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();}
 async function services(){await button('Services').click();await page.getByText('150 of 150 units',{exact:true}).waitFor();}
 async function expectVisible(){await dialog.waitFor();assert.ok(await dialog.evaluate(e=>{const r=e.getBoundingClientRect();return e.open&&r.top>=0&&r.left>=0&&r.right<=innerWidth+1&&r.bottom<=innerHeight+1;}));}
 async function closeAndFocus(unit){await close().click();await dialog.waitFor({state:'hidden'});await page.waitForFunction(label=>document.activeElement?.getAttribute('aria-label')===label,'Logs: '+unit);}
 await page.goto('http://127.0.0.1:'+server.address().port);await login();await services();assert.equal(await page.getByRole('row').filter({hasText:'fixture-arbitrary.service'}).getByRole('button',{name:/Logs:/}).count(),0);assert.equal(await trigger('fixture-arbitrary.service').count(),0);
 journalMode='slow';await trigger('ufw.service').focus();await trigger('ufw.service').press('Enter');await expectVisible();await dialog.getByText('Reading service journal…',{exact:true}).waitFor();assert.equal(await close().evaluate(e=>e===document.activeElement),true);await page.screenshot({path:resolve(output,'01-visible-loading.png')});
 while(!slow)await new Promise(r=>setTimeout(r,10));slow();await dialog.getByText('Showing 50 of 50 entries',{exact:true}).waitFor();assert.equal(await dialog.locator('.journal-entry').count(),50);assert.equal(await dialog.locator('time').first().getAttribute('datetime'),new Date(1798380000123).toISOString());assert.notEqual(await dialog.locator('time').first().textContent(),'1798380000123456');await dialog.getByText('Time unavailable',{exact:true}).waitFor();assert.equal(await dialog.locator('.journal-entry img').count(),0);assert.equal(await dialog.locator('.journal-entry').nth(2).evaluate(e=>e.scrollWidth<=e.clientWidth+2),true);await page.screenshot({path:resolve(output,'02-desktop.png')});
 const filter=dialog.getByLabel('Filter loaded messages');await filter.fill(' unique UFW ');await dialog.getByText('Showing 1 of 50 entries',{exact:true}).waitFor();await filter.fill('nothing matches');await dialog.getByText('No loaded messages match this filter.').waitFor();await filter.fill('');await dialog.getByText('Showing 50 of 50 entries').waitFor();assert.equal(requests.length,1);
 for(let i=0;i<6;i++){await page.keyboard.press('Tab');assert.equal(await dialog.evaluate(e=>e.contains(document.activeElement)),true);}for(let i=0;i<6;i++){await page.keyboard.press('Shift+Tab');assert.equal(await dialog.evaluate(e=>e.contains(document.activeElement)),true);}
 await page.keyboard.press('Escape');await dialog.waitFor({state:'hidden'});await page.waitForFunction(()=>document.activeElement?.getAttribute('aria-label')==='Logs: ufw.service');await page.locator('.journal-entry').first().waitFor({state:'detached'});assert.equal(await page.locator('.journal-entry').count(),0);
 journalMode='error';await trigger('ssh.service').click();await expectVisible();await dialog.getByText('Journal temporarily unavailable',{exact:true}).waitFor();journalMode='empty';await dialog.getByRole('button',{name:'Retry journal'}).click();await dialog.getByText('No journal entries reported for this unit.',{exact:true}).waitFor();journalMode='oversize';await dialog.getByRole('button',{name:'Refresh journal'}).click();await dialog.getByText('Invalid or incomplete journal response. Retry journal.',{exact:true}).waitFor();assert.equal(await dialog.locator('.journal-entry').count(),0);await closeAndFocus('ssh.service');
 journalMode='slow';slow=null;await trigger('ufw.service').click();await dialog.getByText('Reading service journal…',{exact:true}).waitFor();while(!slow)await new Promise(r=>setTimeout(r,10));await closeAndFocus('ufw.service');journalMode='full';await trigger('nginx.service').click();await dialog.getByText('Unique nginx.service STARTED',{exact:true}).waitFor();slow();await page.waitForTimeout(100);assert.equal(await dialog.getByText('Unique ufw.service STARTED',{exact:true}).count(),0);assert.equal(await dialog.locator('.journal-entry').count(),50);
 for(const width of [390,320]){await page.setViewportSize({width,height:700});await expectVisible();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));assert.equal(await dialog.locator('.journal-entry').nth(2).evaluate(e=>e.scrollWidth<=e.clientWidth+2),true);await page.screenshot({path:resolve(output,`03-mobile-${width}.png`)});}
 await closeAndFocus('nginx.service');await page.setViewportSize({width:1440,height:900});await button('Sign out').click();role='viewer';await login();assert.equal(await button('Services').count(),0);await button('Sign out').click();role='admin';mode='docker-lab';await login();await services();await page.locator('details.package-details summary').click();assert.equal(await page.getByRole('button',{name:/^Logs:/}).count(),0);assert.equal(mutation,0);
 await writeFile(resolve(output,'report.json'),JSON.stringify({scope:'Synthetic actual Chromium only; no real journal data',units:150,requests,mutation,checks:['immediate visible modal','bounded/timezone/invalid timestamps','filter local only','error/empty/malformed','focus trap/Escape/return','cancel late response','desktop/mobile','role/mode selected-only']},null,2));
 console.log('PASS visible selected-service journal modal: 150 units, bounded 50, readable local timezone, all states and filtering, keyboard focus/close/cancel, mobile, selected role/mode, no writes');
}finally{await browser.close();await new Promise(r=>server.close(r));}
