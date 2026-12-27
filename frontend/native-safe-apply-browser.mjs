// Actual installed native API + production Angular GUI, via test-only private Multipass guest relay.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid');
const ip=process.env.WF_NATIVE_GUEST_IP??'';
const privateIp=isIP(ip)===4 && (/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip));
assert.ok(process.env.GITHUB_ACTIONS==='true'&&privateIp&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native GitHub Actions guest only.');
const pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD;
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
// Pin only this ephemeral guest certificate (verified separately via curl CA); no blanket TLS bypass.
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
let page;
try {
 const context=await browser.newContext({viewport:{width:1280,height:800}});
 page=await context.newPage();
 page.on('pageerror',e=>console.error('native UI exception:',e.message));
 page.on('requestfailed',r=>console.error('native request failure:',new URL(r.url()).pathname,r.failure()?.errorText));
 page.on('response',r=>console.log('native response:',new URL(r.url()).pathname,r.status()));
 await page.goto(url.href);await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await page.locator('#loginName').fill('wf-browser-admin');await page.locator('#loginPassword').fill(password);
 await page.getByRole('button',{name:'Sign in'}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByRole('heading',{name:'Firewall Safe Apply'}).waitFor();
 await page.getByRole('button',{name:'Add rule'}).click();await page.getByLabel('First port',{exact:true}).fill('18090');await page.getByLabel('Last port',{exact:true}).fill('18090');
 await page.getByRole('button',{name:'Preview change'}).click();const apply=page.getByRole('button',{name:'Apply with rollback'});await apply.waitFor();assert.equal(await apply.isEnabled(),false);
 await page.getByLabel(/understand the risks/).check();await apply.click();await page.getByText(/Confirmation pending/).waitFor();
 assert.equal(await page.getByRole('button',{name:'Confirm change'}).isEnabled(),false);
 // Close only the modal (never commit/rollback), then navigate to test host-side pending restoration.
 await page.getByRole('button',{name:'Close review',exact:true}).click();await page.getByRole('button',{name:'Review pending change',exact:true}).waitFor();
 await page.getByRole('button',{name:'Overview',exact:true}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Firewall',exact:true}).click();await page.getByText(/Confirmation pending/).waitFor();
 await page.getByRole('button',{name:'Roll back now'}).click();await page.getByRole('button',{name:'Add rule'}).waitFor();await page.getByText('Raw UFW diagnostic (read-only)').click();
 await page.locator('.rule-list').getByText(/18090\/tcp/).waitFor({state:'hidden'});
 await page.getByRole('button',{name:'Activity',exact:true}).click();
 await page.getByRole('heading',{name:'Persistent firewall audit'}).waitFor();
 await page.getByRole('row').filter({hasText:'wf-browser-admin'}).filter({hasText:'rolled-back'}).waitFor();
 await page.getByRole('button',{name:'Services',exact:true}).click();
 await page.getByRole('heading',{name:'Ubuntu services'}).waitFor();
 await page.getByRole('row').filter({hasText:'wallforge-api.service'}).waitFor();
 await page.getByRole('row').filter({hasText:'openssh-server'}).waitFor();
 await page.getByRole('row').filter({hasText:'openssh-server'}).getByRole('button',{name:'Logs: ssh.service'}).click();
 await page.getByRole('dialog',{name:'Recent journal: ssh.service'}).waitFor();
 await page.getByRole('dialog').locator('.journal-entry').first().or(page.getByRole('dialog').getByText('No journal entries reported for this unit.',{exact:true})).waitFor();
 await page.getByRole('dialog').getByRole('button',{name:'Close',exact:true}).click();
 console.log('PASS actual installed service inventory, package catalogue and journal UI');
 const meta=await page.evaluate(async()=>{const r=await fetch('/api/auth/me');return {status:r.status,body:await r.json()};});
 assert.equal(meta.status,200);assert.equal(Date.parse(meta.body.expiresAtUtc)-Date.parse(meta.body.issuedAtUtc),20*60*1000);
 await page.locator('.account-expiry').filter({hasText:'Expires in'}).waitFor();
 const second=await context.newPage();await second.goto(url.href);await second.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
 await second.getByRole('heading',{name:'Secure sign in'}).waitFor({timeout:18000});
 await second.close();console.log('PASS actual installed fixed session metadata and cross-tab automatic sign out');
 console.log('PASS actual installed native production browser login, preview, apply, pending recovery and explicit rollback');
 await page.close();
} catch(error) {
 console.error('Native UI diagnosis:',page?.url(),(await page?.locator('body').evaluate(body=>{const clone=body.cloneNode(true);clone.querySelectorAll('.journal-dialog').forEach(x=>x.remove());return clone.textContent;}).catch(()=>'unavailable'))?.replaceAll(password,'[redacted]').slice(0,2000));
 throw error;
} finally {await browser.close();}
