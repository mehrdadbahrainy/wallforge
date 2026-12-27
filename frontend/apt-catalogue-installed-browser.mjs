// Actual candidate package served by ordinary disposable CI Docker without systemd.
// No host system bus, no certificate bypass beyond the independently verified ephemeral SPKI.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
const url=new URL(process.env.WF_APT_LAB_URL??'https://invalid.invalid');
const pin=process.env.WF_APT_LAB_SPKI,password=process.env.WF_APT_LAB_PASSWORD;
assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(url.protocol,'https:');assert.equal(url.hostname,'127.0.0.1');assert.equal(url.port,'16444');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
let page;
try{
 page=await browser.newPage({viewport:{width:1280,height:800}});
 await page.goto(url.href);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await page.locator('#loginName').fill('wf-apt-browser-admin');await page.locator('#loginPassword').fill(password);
 await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Services',exact:true}).click();await page.getByRole('heading',{name:'APT package catalogue'}).waitFor();
 await page.getByLabel('Search package name').fill('ufw');
 const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/host/services/packages');
 await page.getByRole('button',{name:'Browse packages'}).click();const api=await response;assert.equal(api.status(),200);
 const data=await api.json();const ufw=data.items.find(p=>p.name==='ufw');assert.ok(ufw&&ufw.installedVersion&&ufw.candidateVersion&&ufw.installationSupported===false);
 const table=page.getByRole('region',{name:'APT package catalogue table'});const row=table.getByRole('row').filter({has:page.getByText('ufw',{exact:true})});await row.waitFor();
 await row.getByText(ufw.installedVersion,{exact:true}).first().waitFor();await row.getByText('Read-only in this environment',{exact:true}).waitFor();
 assert.equal(await table.getByRole('button',{name:'Install',exact:true}).count(),0);
 await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 console.log('PASS actual installed ordinary Docker Chromium: catalogue independently available without systemd, authentic local installed/candidate data, no mutation');
}finally{await page?.close();await browser.close();}
