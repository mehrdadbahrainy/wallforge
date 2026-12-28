import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid');
const ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD;
// Future integrated native gate only. Coordinator provides fixture-owned peer,
// dual-stack TCP/UDP listeners, scoped relay, PAM admin and stock active UFW.
// No topology, UFW-policy or config writes from this browser fixture.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_P2C==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native P2C GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
const hashes=()=>vm('sha256sum','/etc/ufw/user.rules','/etc/ufw/user6.rules','/etc/ufw/ufw.conf','/etc/default/ufw','/etc/ufw/sysctl.conf');
const owned=()=>[4,6].map(f=>vm(f===4?'iptables':'ip6tables','-S').split('\n').filter(l=>/^-A ufw6?-user-(?:input|output|logging-input|logging-output|logging-forward) /.test(l)));
const start=hashes(),chains=owned();
const udp="import socket,sys\ns=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)\ns.settimeout(2)\ns.sendto(b'wf-ui-annotation',(sys.argv[2],18080))\nassert s.recv(64)==b'wf-ui-annotation'\nprint('echo')";
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),mutations=[];
 page.on('request',req=>{const p=new URL(req.url()).pathname;if(req.method()==='POST'&&p.includes('/firewall/changes/'))mutations.push(p.split('/').pop());});
 await page.goto(url.href);await page.locator('#loginName').fill('wf-p2c-browser-admin');await page.locator('#loginPassword').fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Firewall',exact:true}).click();
 const button=name=>page.getByRole('button',{name,exact:true}),modal=page.locator('dialog.firewall-dialog'),field=name=>modal.getByLabel(name,{exact:true});
 const ready=()=>page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
 const get=async path=>page.evaluate(async p=>{const r=await fetch(p,{cache:'no-store'});return {status:r.status,body:await r.json()}},path);
 const readRules=async()=>{for(const ms of [0,300,700]){if(ms)await new Promise(r=>setTimeout(r,ms));const out=await get('/api/host/firewall/rules');if(out.status===200)return out.body;assert.equal(out.status,409);assert.equal(out.body.error,'Another firewall request is in progress.');}throw Error('Read-only contention exhausted');};
 const preview=async()=>{const result=page.waitForResponse(r=>r.url().endsWith('/changes/preview'));await button('Preview change').click();const res=await result;assert.equal(res.status(),200);return res.json();};
 const apply=async(del=false)=>{const a=button(del?'Delete with rollback':'Apply with rollback');await a.waitFor();assert.equal(await a.isEnabled(),false);await modal.getByLabel(/understand the risks/).check();await a.click();await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button(del?'Confirm deletion':'Confirm change').isEnabled(),false);vm('test','-e','/var/lib/wallforge-agent/pending.json');};
 const confirm=async(del=false)=>{await modal.getByLabel(/verified external connectivity/).check();await button(del?'Confirm deletion':'Confirm change').click();await ready();vm('test','!','-e','/var/lib/wallforge-agent/pending.json');};
 const rollback=async()=>{await button('Roll back now').click();await ready();vm('test','!','-e','/var/lib/wallforge-agent/pending.json');};
 await ready();const before=await readRules();assert.equal(before.ruleCapabilities.annotationSelectors.available,true);
 for(const family of [4,6])for(const protocol of ['tcp','udp']){
  const host=family===4?'198.18.0.1':'2001:db8:31::1',peer=family===4?'198.18.0.2':'2001:db8:31::2',address=family===4?host:'['+host+']';
  const args=protocol==='tcp'?['curl','--noproxy','*','--max-time','2','-fsS','http://'+address+':18080/']:['python3','-c',udp,String(family===4?2:10),host];
  const packet=expected=>{const a=['ip','netns','exec','wf-peer',...args];if(expected)assert.ok(vm(...a).length>0);else assert.throws(()=>vm(...a),e=>protocol==='tcp'?[7,28].includes(e.status):e.status===1&&/TimeoutError|ConnectionRefusedError/.test(String(e.stderr)));};
  const match=family===4?'iptables':'ip6tables',prefix=family===4?'ufw':'ufw6';
  const logging=()=>vm(match,'-S',prefix+'-user-logging-input').split('\n').filter(x=>x.includes('--dport 18080')&&x.includes('-j LOG'));
  const count=()=>vm(match,'-L',prefix+'-user-logging-input','-v','-x','-n').split('\n').filter(x=>x.includes(' dpt:18080')&&x.includes(' LOG ')).reduce((n,x)=>n+Number(x.trim().split(/\s+/)[0]),0);
  // Listener must be independently reachable locally, before a firewall denial counts.
  assert.ok(vm(...args).length>0);packet(false);
  await button('Add rule').click();await field('Direction').waitFor();
  await field('IP version').selectOption({label:'IPv'+family});await field('Protocol').selectOption(protocol);await field('Source IP/CIDR').fill(peer+(family===4?'/32':'/128'));await field('Destination IP/CIDR').fill(host+(family===4?'/32':'/128'));
  await field('First port').fill('18080');await field('Last port').fill('18080');await field('Per-rule logging').selectOption('log');await field('Comment (optional)').fill('Browser 42 - سلام');
  const p=await preview();assert.equal(p.after.logMode,'log');assert.equal(p.after.comment,'Browser 42 - سلام');assert.equal(p.after.family,family);assert.equal(p.after.protocol,protocol);assert.equal(p.after.source,peer+(family===4?'/32':'/128'));assert.equal(p.after.destination,host+(family===4?'/32':'/128'));assert.deepEqual([p.after.portStart,p.after.portEnd],[18080,18080]);assert.equal(p.after.direction??'in','in');assert.equal(p.after.interface??null,null);assert.equal(p.after.sourcePorts,undefined);assert.equal(p.after.destinationPorts,undefined);
  const selector=['-p',protocol,'-s',p.after.source,'-d',p.after.destination,'--dport','18080'];
  const kernel=()=>{vm(match,'-C',prefix+'-user-input',...selector,'-j','ACCEPT');vm(match,'-C',prefix+'-user-input',...selector,'-j',prefix+'-user-logging-input');};
  await apply();kernel();assert.equal(logging().length,1);assert.match(logging()[0],/--ctstate NEW.*--limit 3\/(?:min|minute).*--limit-burst 10/);packet(true);assert.ok(count()>0);
  assert.ok(vm('cat',family===4?'/etc/ufw/user.rules':'/etc/ufw/user6.rules').includes('comment='+Buffer.from(p.after.comment).toString('hex')));await confirm();
  const inv=await readRules(),row=inv.rules.find(r=>JSON.stringify(r.rule)===JSON.stringify(p.after)||r.rule?.comment===p.after.comment&&r.family===(family===4?'ipv4':'ipv6')&&r.protocol===protocol);assert.ok(row?.manageable);
  const old=hashes(),oldChains=owned(),number=row.logicalPosition??row.position;
  await button('Edit rule '+number).click();await field('Per-rule logging').waitFor();assert.equal(await field('Comment (optional)').inputValue(),p.after.comment);await field('Per-rule logging').selectOption('log-all');await field('Comment (optional)').fill('All matching 43');
  const q=await preview();assert.deepEqual(q.selectedRule,p.after);assert.equal(q.after.logMode,'log-all');assert.equal(q.after.comment,'All matching 43');assert.deepEqual(q.after,{...p.after,logMode:'log-all',comment:'All matching 43'});await apply();kernel();assert.equal(logging().length,1);assert.doesNotMatch(logging()[0],/--ctstate NEW/);assert.match(logging()[0],/--limit 3\/(?:min|minute).*--limit-burst 10/);packet(true);assert.ok(count()>0);assert.ok(vm('cat',family===4?'/etc/ufw/user.rules':'/etc/ufw/user6.rules').includes('comment='+Buffer.from(q.after.comment).toString('hex')));await rollback();
  assert.equal(hashes(),old);assert.deepEqual(owned(),oldChains);kernel();
  const restored=await readRules();assert.ok(restored.rules.some(r=>r.rule?.comment===p.after.comment&&r.rule.logMode==='log'));
  await button('Delete rule '+number).click();await preview();await apply(true);packet(false);await confirm(true);
  assert.equal(hashes(),start);assert.deepEqual(owned(),chains);assert.throws(()=>vm(match,'-C',prefix+'-user-input',...selector,'-j','ACCEPT'),e=>e.status===1);
 }
 const after=await readRules();assert.equal(after.snapshot,before.snapshot);
 assert.deepEqual(mutations,Array.from({length:4},()=>['preview','apply','confirm','preview','apply','rollback','preview','apply','confirm']).flat());
 console.log('PASS installed P2C browser: actual IPv4/IPv6 TCP/UDP log and log-all rule bodies, positive/negative packets, native metadata, exact rollback and cleanup.');
}finally{await browser.close();}
