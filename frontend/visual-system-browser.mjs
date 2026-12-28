import { fixtureSession, refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
// Sanctioned synthetic visual/contrast acceptance: no production credentials,
// host services, or mutations. The HTTP contracts below are fixtures only.
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import {ruleRow,ruleSnapshot} from './firewall-fixture.mjs';
import { createServer } from 'node:http';
import { readFile,mkdir,writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
const root=resolve('dist/wallforge/browser');
const output=resolve('visual-review-evidence');await mkdir(output,{recursive:true});
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json','.png':'image/png','.ico':'image/x-icon'};
const server=createServer(async(req,res)=>{try{
 const f=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);if(f!==root&&!f.startsWith(root+'/')){res.writeHead(403);res.end();return;}
 const file=f===root?resolve(root,'index.html'):f;res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});res.end(await readFile(file));
}catch{res.writeHead(404);res.end();}});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});let page;
try {
 page=await browser.newPage({viewport:{width:1440,height:900},deviceScaleFactor:1});
 let signed=false,role='admin',mode='native',labInventory='ready',change='none',deny=false;const checks=[];
 const units=Array.from({length:80},(_,i)=>({unit:['systemd-networkd','nginx','ssh','docker','containerd','wallforge-api','ufw','systemd-journald','backup-scheduler','apt-daily'][i%10]+(i<10?'':'-'+i)+'.service',load:i%9===0?'not-found':'loaded',active:i%6===0?'failed':i%4===0?'inactive':'active',sub:i%6===0?'failed':i%4===0?'dead':'running',boot:i%5===0?'disabled':'enabled',actions:i===1?['start','stop','restart','enable','disable']:[]}));
 units[2]={...units[2],active:'',sub:'',boot:'',load:''};units[3]={...units[3],active:'activating',sub:'start'};units[4]={...units[4],active:'future-state',sub:'other'};
 const groups=Array.from({length:24},(_,i)=>({name:i===0?'wallforge-admin':'service-group-'+i,gid:1000+i,members:i===0?['review-admin']:i%2===0?['fixture-service-'+i]:[]}));
 const users=Array.from({length:35},(_,i)=>({userName:i===0?'review-admin':'fixture-service-'+i,uid:1000+i,gid:1000+i,home:i===0?'/home/review-admin':'/var/lib/fixture-service-'+i,shell:i===0?'/bin/bash':'/usr/sbin/nologin',systemAccount:i!==0}));
 const audit=Array.from({length:30},(_,i)=>({when:'2026-12-27T14:'+String(i).padStart(2,'0')+':00Z',event:i%2===0?'login.accepted':'inventory.servers',actor:'review-admin'}));
 const durable=Array.from({length:40},(_,i)=>({whenUtc:'2026-12-27T14:00:00Z',event:i%2===0?'confirmed':'rolled-back',actor:'review-admin',changeId:i.toString(16).padStart(48,'0')}));
 const rules=['[ 1] 22/tcp ALLOW IN Anywhere','[ 2] 443/tcp ALLOW IN Anywhere','[ 3] 18080/tcp DENY IN 192.0.2.0/24','[ 4] 22/tcp (v6) ALLOW IN Anywhere (v6)'];
 const catalogue=[{package:'ufw',unit:'ufw.service',installed:'0.36.2-6',candidate:'0.36.2-6',job:['inactive','success']},{package:'openssh-server',unit:'ssh.service',installed:'1:9.6p1-3ubuntu13.8',candidate:'1:9.6p1-3ubuntu13.8',job:['inactive','success']},{package:'nginx',unit:'nginx.service',installed:'(none)',candidate:'1.24.0-2ubuntu7.3',job:['inactive','success']}];
 await page.route('**/api/**',async route=>{
  const p=new URL(route.request().url()).pathname;
  const reply=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(p.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?authenticationFixture.instance:null});
  if(p.endsWith('/login')){if(deny)return reply(401,{});signed=true;authenticationFixture=fixtureSession('review-admin',role,mode);return reply(200,authenticationFixture);}
  if(p.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
  if(!signed)return reply(401,{});
  if(p.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(p.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
  if(p.endsWith('/firewall/rules'))return reply(200,ruleSnapshot([ruleRow(1,{port:22,protectedRule:true}),ruleRow(2),ruleRow(3,{action:'deny',port:18080,source:'192.0.2.0/24'}),ruleRow(4,{family:6,port:22,protectedRule:true})]));
  if(p.endsWith('/firewall'))return reply(200,{available:true,status:'active',rules,error:null});
  if(p.endsWith('/users'))return reply(200,{users,groups});
  if(p.endsWith('/audit'))return reply(role==='admin'?200:403,audit);
  if(p.endsWith('/services/inventory')){if(labInventory==='slow')await new Promise(r=>setTimeout(r,350));if(labInventory==='unavailable')return reply(503,{error:'Docker lab service inventory unavailable.'});return reply(200,{readOnly:mode!=='native',mode,units:labInventory==='empty'?[]:units.map(u=>mode==='native'?u:{...u,actions:[]}),catalog:labInventory==='empty'?[]:catalogue});}
  if(p.endsWith('/services/logs'))return reply(200,{entries:Array.from({length:12},(_,i)=>({timestamp:'2026-12-27T14:00:'+String(i).padStart(2,'0')+'Z',message:'fixture journal message '+i+' - service lifecycle entry; no real user data'}))});
  if(p.endsWith('/services/action'))return reply(200,{accepted:true});
  if(p.endsWith('/changes/history'))return reply(200,{events:durable});
  if(p.endsWith('/changes/pending'))return reply(200,change==='pending'?{pending:true,changeId:'a'.repeat(48),actor:'review-admin',deadlineUtc:Date.now()/1000+90,before:rules,after:rules.concat('[ 5] 8080/tcp ALLOW IN Anywhere')}:{pending:false});
  if(p.endsWith('/changes/preview'))return reply(200,{changeId:'a'.repeat(48),operation:'create',before:null,after:{action:'allow',protocol:'tcp',family:4,source:'0.0.0.0/0',destination:'0.0.0.0/0',portStart:8080,portEnd:8080},expiresIn:120,rollbackSeconds:90,protectedPorts:[22,5443],warning:'Verify reachability'});
  if(p.endsWith('/changes/apply')){change='pending';return reply(200,{pending:true,changeId:'a'.repeat(48),actor:'review-admin',deadlineUtc:Date.now()/1000+90,before:rules,after:rules.concat('[ 5] 8080/tcp ALLOW IN Anywhere')});}
  if(p.endsWith('/changes/rollback')||p.endsWith('/changes/confirm')){change='none';return reply(200,{pending:false});}
  return reply(404,{});
 });
 const shot=async n=>{
  await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  await page.screenshot({path:resolve(output,n+'.png')});
  checks.push({screen:n,viewport:page.viewportSize()});
  console.log('VISUAL '+n);
 };
 const nav=async n=>{await page.getByRole('button',{name:n,exact:true}).click();await page.getByRole('heading',{name:n,exact:true}).waitFor();};
 const login=async()=>{await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await page.locator('#loginName').fill('review-admin');await page.locator('#loginPassword').fill('fixture-only-password');await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();};
 const logout=async()=>{await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();};
 const luma=rgb=>{const [r,g,b]=rgb.match(/[\d.]+/g).slice(0,3).map(Number).map(x=>x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4);return .2126*r+.7152*g+.0722*b;};
 const contrast=(a,b)=>{const [lo,hi]=[luma(a),luma(b)].sort((x,y)=>x-y);return (hi+.05)/(lo+.05);};
 const contrastControl=async(locator,name,{field=false,minimum=4.5}={})=>{
  const sample=await locator.evaluate(e=>{
   const style=getComputedStyle(e);const rect=e.getBoundingClientRect();
   let bg=style.backgroundColor;
   for(let p=e.parentElement;bg==='rgba(0, 0, 0, 0)'&&p;p=p.parentElement)bg=getComputedStyle(p).backgroundColor;
   return {fg:style.color,bg,border:style.borderTopColor,placeholder:getComputedStyle(e,'::placeholder').color,height:rect.height};
  });
  const ratio=contrast(sample.fg,sample.bg);
  assert.ok(ratio>=minimum,name+' text contrast '+ratio);
  assert.ok(sample.height>=40,name+' interactive height');
  if(field){assert.ok(luma(sample.bg)<.25,name+' must be dark');assert.ok(contrast(sample.border,sample.bg)>=3,name+' border contrast');assert.ok(contrast(sample.placeholder,sample.bg)>=4.5,name+' placeholder contrast');}
  checks.push({control:name,contrast:ratio,borderContrast:field?contrast(sample.border,sample.bg):undefined,placeholderContrast:field?contrast(sample.placeholder,sample.bg):undefined,height:sample.height});
 };
 const noDocumentOverflow=async()=>assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'Document horizontal overflow');
 const shellRightEdge=async()=>{
  const geometry=await page.evaluate(()=>{
   const main=document.querySelector('main.content'),inner=main.querySelector('.content-inner');
   return {mainRight:main.getBoundingClientRect().right,width:innerWidth,mainWidth:main.clientWidth,innerWidth:inner.clientWidth,documentY:scrollY,innerOverflow:getComputedStyle(inner).overflowY,bodyWidth:document.documentElement.scrollWidth};
  });
  assert.ok(Math.abs(geometry.mainRight-geometry.width)<=1,'Main scrollbar must align to viewport right');
  assert.equal(geometry.documentY,0);assert.equal(geometry.innerOverflow,'visible');assert.ok(geometry.bodyWidth<=geometry.width+1);
  checks.push({shell:geometry});
 };

 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.getByRole('heading',{name:'Secure sign in'}).waitFor();await shot('01-sign-in');
 await contrastControl(page.locator('#loginName'),'Login input',{field:true});
 await contrastControl(page.getByRole('button',{name:'Sign in'}),'Primary login action');
 deny=true;await page.locator('#loginName').fill('review-admin');await page.locator('#loginPassword').fill('fixture-only-password');await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('alert').waitFor();await shot('01b-login-error');deny=false;
 await login();await shot('02-overview');await shellRightEdge();
 await nav('Firewall');await page.getByRole('heading',{name:'Firewall Safe Apply'}).waitFor();await page.getByRole('region',{name:/Structured firewall rule table/}).waitFor();await shot('03-firewall');
 await page.getByRole('button',{name:'Add rule'}).click();await contrastControl(page.getByLabel('Source IP/CIDR'),'Safe Apply source input',{field:true});
 await contrastControl(page.getByLabel('First port'),'Safe Apply port',{field:true});
 await contrastControl(page.getByLabel('IP version',{exact:true}),'Safe Apply family select');
 await page.getByLabel('First port',{exact:true}).fill('8080');await page.getByLabel('Last port',{exact:true}).fill('8080');
 await page.getByRole('button',{name:'Preview change'}).click();await page.getByRole('button',{name:'Apply with rollback'}).waitFor();assert.equal(await page.getByRole('button',{name:'Apply with rollback'}).isEnabled(),false);await page.getByRole('button',{name:'Apply with rollback'}).scrollIntoViewIfNeeded();await shot('04-firewall-preview');
 await page.getByLabel(/understand the risks/).check();await page.getByRole('button',{name:'Apply with rollback'}).click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await page.getByRole('button',{name:'Confirm change'}).isEnabled(),false);await page.getByText(/Confirmation pending/).scrollIntoViewIfNeeded();await shot('05-firewall-pending');await page.getByRole('button',{name:'Roll back now'}).click();
 await nav('Local users');await page.getByText('review-admin',{exact:true}).first().waitFor();await shot('06-users');
 await nav('Services');await page.getByRole('row').filter({hasText:'nginx.service'}).waitFor();await shot('07-services');
 await contrastControl(page.getByLabel('Filter services'),'Services filter',{field:true});
 await page.setViewportSize({width:1920,height:889});await shellRightEdge();
 const wide=await page.evaluate(()=>{const main=document.querySelector('main.content');return [main.clientWidth,main.querySelector('.content-inner').clientWidth];});
 assert.ok(wide[0]>wide[1],'Wide reading wrapper must not own the scrollbar');
 await page.locator('main.content').evaluate(e=>e.scrollTo({top:1200,behavior:'instant'}));
 await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 const sticky=await page.evaluate(()=>{const r=s=>document.querySelector(s).getBoundingClientRect();return {mainTop:r('main.content').top,toolbarTop:r('.service-inventory .filter-toolbar').top,toolbarBottom:r('.service-inventory .filter-toolbar').bottom,tableHeadTop:r('.service-inventory th').top,fieldsRight:r('.unit-filter-fields').right,tableRight:r('.service-inventory table').right,docY:scrollY,headerY:r('.topbar').top};});
 assert.ok(Math.abs(sticky.mainTop-sticky.toolbarTop)<=1,'Service filter toolbar must remain visible');
 assert.ok(Math.abs(sticky.toolbarBottom-sticky.tableHeadTop)<=1,'Service table headings should stick below filter');
 assert.ok(Math.abs(sticky.fieldsRight-sticky.tableRight)<=2,'Filter field grid must align with the table');assert.equal(sticky.docY,0);assert.equal(sticky.headerY,0);checks.push({stickyServices:sticky});await shot('07b-wide-sticky-services');
 await page.setViewportSize({width:1440,height:900});await page.locator('main.content').evaluate(e=>e.scrollTo({top:0,behavior:'instant'}));
 await page.getByLabel('Filter services').fill('nginx');await page.getByLabel('Filter services').scrollIntoViewIfNeeded();await page.getByText('8 of 80 units',{exact:true}).waitFor();await shot('08-service-filter');
 await page.getByRole('button',{name:'Clear',exact:true}).click();await page.getByText('80 of 80 units',{exact:true}).waitFor();assert.equal(await page.getByLabel('Filter services').inputValue(),'');
 const region=page.getByRole('region',{name:'Installed service units table'});
 const rowNames=()=>region.locator('tbody tr td:first-child').allTextContents();
 const sortedBy=(key,direction)=>region.locator('th[aria-sort='+direction+']').getByRole('button',{name:'Sort by '+key,exact:true}).waitFor();
 const count=async n=>page.getByText(n+' of 80 units',{exact:true}).waitFor();
 const runtime=page.getByLabel('Runtime',{exact:true}),load=page.getByLabel('Load state',{exact:true}),boot=page.getByLabel('Boot policy',{exact:true});
 await runtime.selectOption('unknown');await count(2);assert.deepEqual((await rowNames()).sort(),['containerd.service','ssh.service']);await load.selectOption('unknown');await boot.selectOption('unknown');await count(1);assert.deepEqual(await rowNames(),['ssh.service']);await load.selectOption('');await boot.selectOption('');await count(2);
 await runtime.selectOption('inactive');const activeRows=await region.locator('tbody tr td:nth-child(3)').allTextContents();assert.ok(activeRows.length>0&&activeRows.every(x=>x.startsWith('inactive /')));
 await runtime.selectOption('transitioning');await count(1);assert.deepEqual(await rowNames(),['docker.service']);
 await runtime.selectOption('active');await load.selectOption('loaded');await boot.selectOption('enabled');await page.getByLabel('Filter services').fill(' NGINX ');
 const matches=units.filter(u=>u.unit.includes('nginx')&&u.active==='active'&&u.load==='loaded'&&u.boot==='enabled');await count(matches.length);
 assert.deepEqual((await rowNames()).sort(),matches.map(u=>u.unit).sort());await shot('08b-combined-service-filter');
 await page.getByRole('button',{name:'Refresh services'}).click();await count(matches.length);assert.equal(await runtime.inputValue(),'active');
 await page.getByRole('button',{name:'Reset filters & sort'}).click();await count(80);
 const namesAsc=await rowNames();const sortUnit=region.getByRole('button',{name:'Sort by Unit'});await sortUnit.focus();await sortUnit.press('Enter');await sortedBy('Unit','descending');assert.deepEqual(await rowNames(),namesAsc.slice().reverse());
 for(const key of ['Load state','Runtime','Boot policy']){const header=region.getByRole('button',{name:'Sort by '+key});await header.click();await sortedBy(key,'ascending');const first=await rowNames();assert.equal(first.length,80);await header.click();await sortedBy(key,'descending');assert.notDeepEqual(await rowNames(),first);}
 await shot('08c-sorted-services');
 const goCatalogue=page.getByRole('link',{name:'Go to catalogue',exact:true});await goCatalogue.focus();await goCatalogue.press('Enter');
 await page.waitForFunction(()=>{const h=document.getElementById('apt-package-catalogue'),r=h?.getBoundingClientRect();return !!r&&r.top>=document.querySelector('main.content').getBoundingClientRect().top-2&&r.bottom<=innerHeight+2&&document.activeElement===h&&scrollY===0;});
 assert.equal(await region.locator('th[aria-sort=descending]').count(),1,'Jump preserves sort state');
 const goInventory=page.getByRole('link',{name:'Back to service inventory',exact:true});await goInventory.focus();await goInventory.press('Enter');
 await page.waitForFunction(()=>{const h=document.getElementById('service-inventory-heading'),r=h?.getBoundingClientRect();return !!r&&r.top>=document.querySelector('main.content').getBoundingClientRect().top-2&&r.bottom<=innerHeight+2&&document.activeElement===h&&scrollY===0;});
 await page.setViewportSize({width:1101,height:800});await noDocumentOverflow();await page.locator('main.content').evaluate(e=>e.scrollTo({top:1200,behavior:'instant'}));await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 const narrow=await page.evaluate(()=>{const t=document.querySelector('.unit-filter-toolbar').getBoundingClientRect();const fields=[...document.querySelectorAll('.unit-filter-fields input,.unit-filter-fields select')].map(e=>e.getBoundingClientRect());return fields.every(f=>f.x>=t.x&&f.right<=t.right+1&&f.bottom<=t.bottom+1);});assert.equal(narrow,true,'Narrow desktop filter controls must remain within sticky toolbar');await page.setViewportSize({width:1440,height:900});await page.getByRole('button',{name:'Reset filters & sort'}).click();await count(80);await sortedBy('Unit','ascending');assert.deepEqual(await rowNames(),namesAsc);
 await page.getByLabel('Filter services').fill('nginx');
 await page.getByRole('button',{name:/^Logs:/}).first().click();await page.getByRole('heading',{name:/Recent journal/}).waitFor();await page.getByRole('dialog',{name:/Recent journal/}).getByText(/fixture journal message 0/).waitFor();await shot('09-service-logs');await page.getByRole('dialog').getByRole('button',{name:'Close',exact:true}).click();
 await nav('Activity');await page.getByRole('heading',{name:'Persistent firewall audit'}).waitFor();await shot('10-activity');
 await logout();role='viewer';await login();assert.equal(await page.getByRole('button',{name:'Services',exact:true}).count(),0);assert.equal(await page.getByRole('button',{name:'Activity',exact:true}).count(),0);await shot('10b-viewer-overview');await logout();role='admin';mode='docker-lab';labInventory='slow';await login();await nav('Services');await page.getByText('Reading service inventory…',{exact:true}).waitFor();await shot('11a-lab-loading');await page.getByRole('row').filter({hasText:'nginx.service'}).waitFor();await shot('11-lab-services');
 await page.getByLabel('Runtime',{exact:true}).selectOption('unknown');await count(2);assert.equal(await page.getByRole('button',{name:/^Logs:/}).count(),0);await page.getByRole('button',{name:'Reset filters & sort'}).click();await count(80);
 const details=page.locator('details.package-details');assert.equal(await details.evaluate(e=>e.open),false,'Read-only package disclosure should start compact');
 assert.equal(await page.getByRole('button',{name:'Install',exact:true}).count(),0);assert.equal(await page.getByRole('button',{name:/^Logs:/}).count(),0);
 await details.locator('summary').click();await page.getByRole('cell',{name:'ufw',exact:true}).waitFor();assert.equal(await page.getByRole('columnheader',{name:'Install job',exact:true}).count(),0);await shot('11b-lab-packages');await details.locator('summary').click();
 labInventory='unavailable';await page.getByRole('button',{name:'Refresh services'}).click();await page.getByText('Docker lab service inventory unavailable.',{exact:true}).waitFor();await shot('12-lab-unavailable');
 labInventory='empty';await page.getByRole('button',{name:'Refresh services'}).click();await page.getByText('No service units reported by the local manager.',{exact:true}).waitFor();await shot('13-lab-empty');
 labInventory='ready';await page.getByRole('button',{name:'Refresh services'}).click();await page.getByRole('row').filter({hasText:'nginx.service'}).waitFor();
 await page.setViewportSize({width:390,height:844});await page.evaluate(()=>window.scrollTo(0,0));await noDocumentOverflow();await shot('14-mobile-services');await page.getByLabel('Filter services').scrollIntoViewIfNeeded();await shot('15-mobile-filter');await page.getByRole('link',{name:'Go to catalogue',exact:true}).click();await page.waitForFunction(()=>{const r=document.getElementById('apt-package-catalogue')?.getBoundingClientRect();return !!r&&r.top>=-2&&r.bottom<=innerHeight+2;});await page.getByRole('link',{name:'Back to service inventory',exact:true}).click();await page.waitForFunction(()=>{const r=document.getElementById('service-inventory-heading')?.getBoundingClientRect();return !!r&&r.top>=-2&&r.bottom<=innerHeight+2;});await noDocumentOverflow();await page.getByLabel('Runtime',{exact:true}).selectOption('failed');assert.ok((await rowNames()).length>0);await page.getByRole('button',{name:'Reset filters & sort'}).click();await count(80);
 await page.setViewportSize({width:320,height:700});await page.evaluate(()=>window.scrollTo(0,0));await noDocumentOverflow();await shot('15b-small-mobile');
 await logout();await noDocumentOverflow();await shot('16-mobile-login');
 await writeFile(resolve(output,'report.json'),JSON.stringify({scope:'Synthetic actual Chromium visual acceptance, no real host or production data',checks},null,2));
} finally {await page?.close();await browser.close();await new Promise(r=>server.close(r));}
