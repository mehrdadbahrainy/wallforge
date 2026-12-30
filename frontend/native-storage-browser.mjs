import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid'),ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD;
assert.ok(process.env.GITHUB_ACTIONS==='true'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),requests=[],mutations=[];
 page.on('request',req=>{const p=new URL(req.url());if(p.origin===url.origin&&p.pathname.startsWith('/api/host/')){if(req.method()!=='GET')mutations.push(p.pathname);if(p.pathname==='/api/host/storage')requests.push([req.method(),p.search,req.postData()]);}});
 await page.goto(url.href);await page.locator('#loginName').fill('wf-browser-admin');await page.locator('#loginPassword').fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'View storage inventory',exact:true}).click();
 const panel=page.locator('wf-storage');await panel.getByRole('heading',{name:'Mounted storage'}).waitFor();
 const root=panel.locator('.storage-card').filter({hasText:'OS / root'});await root.getByRole('img').waitFor();
 for(const label of ['Total','Used','Free (incl. reserved)','Available to service'])await root.getByText(label,{exact:true}).waitFor();
 await panel.getByRole('region',{name:'Attached block device inventory'}).waitFor();
 const full=panel.locator('.storage-card').filter({hasText:/wf-storage-fixture-.*alias/});await full.getByRole('img').waitFor();
 await full.getByText('0 B',{exact:true}).first().waitFor();await full.getByText(/2 mount paths/).click();await full.getByText(/data disk/).waitFor();
 const restricted=panel.locator('.storage-card').filter({hasText:/wf-storage-fixture-.*private\/mount/});await restricted.getByText(/Capacity unavailable/).waitFor();
 const obscured=panel.locator('.storage-card').filter({hasText:/wf-storage-fixture-.*cover\/mount/});await obscured.getByText(/Capacity unavailable/).waitFor();
 const remote=panel.locator('.storage-card').filter({hasText:/wf-storage-fixture-.*remote-stalled/});await remote.getByText(/Capacity unavailable/).waitFor();assert.equal(await remote.getByRole('img').count(),0);
 assert.equal(await restricted.getByRole('img').count(),0);assert.equal(await obscured.getByRole('img').count(),0);
 await panel.getByText('No mount observed',{exact:true}).first().waitFor();
 assert.ok(await panel.locator('tbody tr').count()>0);assert.deepEqual(requests,[['GET','',null]]);assert.deepEqual(mutations,[]);
 console.log('PASS actual installed storage browser: native root + full chart, aliases, unavailable/hidden/stalled remote mounts, block inventory, no mutation');
}finally{await browser.close();}
