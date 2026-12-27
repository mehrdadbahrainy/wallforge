// Actual installed production Angular + HTTPS API in a disposable private Docker CI lab.
// Trust only the specific ephemeral certificate pin, verified independently via curl CA.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
const url=new URL(process.env.WF_LAB_URL??'https://invalid.invalid');
const pin=process.env.WF_LAB_SPKI,password=process.env.WF_LAB_PASSWORD;
assert.equal(process.env.GITHUB_ACTIONS,'true');
assert.equal(url.protocol,'https:');assert.equal(url.hostname,'127.0.0.1');assert.equal(url.port,'16443');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
let page;
try {
  page=await browser.newPage({viewport:{width:1280,height:800}});
  await page.goto(url.href);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
  await page.locator('#loginName').fill('wf-docker-browser-admin');await page.locator('#loginPassword').fill(password);
  await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
  await page.getByText('Docker lab · read-only',{exact:true}).waitFor();
  const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/host/services/inventory');
  await page.getByRole('button',{name:'Services',exact:true}).click();
  const inventory=await response;assert.equal(inventory.status(),200);
  const data=await inventory.json();assert.equal(data.readOnly,true);assert.ok(data.units.length>0);
  const unit=data.units.find(u=>u.unit==='systemd-journald.service');assert.ok(unit,'Actual local journald systemd service expected');
  const row=page.getByRole('row').filter({has:page.getByRole('cell',{name:unit.unit,exact:true})});await row.waitFor();
  await row.getByRole('cell',{name:unit.boot,exact:true}).waitFor();
  await row.getByRole('cell',{name:`${unit.active} / ${unit.sub}`,exact:true}).waitFor();
  await page.locator('details.package-details > summary').click();
  await page.getByRole('cell',{name:'ufw',exact:true}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Logs',exact:true}).count(),0);
  assert.equal(await page.getByRole('button',{name:'Install',exact:true}).count(),0);
  assert.equal(await page.getByRole('button',{name:'start',exact:true}).count(),0);
  await page.getByRole('button',{name:'Firewall',exact:true}).click();
  await page.getByText('Firewall Safe Apply is unavailable in this read-only environment.',{exact:true}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Preview change'}).count(),0);
  await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
  console.log('PASS actual installed Docker Chromium admin login, real local service/package data and read-only state');
} finally {await page?.close();await browser.close();}
