
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid');
const ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD;
// Run only with the separately provisioned, exact disposable P2B peer topology
// from the backend native suite. Never create/enable forwarding here.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_P2B==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native P2B GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24);
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
const hashes=()=>vm('sha256sum','/etc/ufw/user.rules','/etc/ufw/user6.rules');
const topology=()=>[vm('ip','-4','route','show','default'),vm('ip','-6','route','show','default'),vm('sysctl','-n','net.ipv4.ip_forward'),vm('sysctl','-n','net.ipv6.conf.all.forwarding'),
 ...[4,6].flatMap(f=>['wf-route-in','wf-route-out'].map(n=>vm('sysctl','-n','net.ipv'+f+'.conf.'+n+'.forwarding'))) ];
const start=hashes(),top=topology();
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),mutations=[];
 page.on('request',req=>{const p=new URL(req.url()).pathname;if(req.method()==='POST'&&p.includes('/firewall/changes/'))mutations.push(p.split('/').pop());});
 await page.goto(url.href);await page.locator('#loginName').fill('wf-p2b-browser-admin');await page.locator('#loginPassword').fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await page.getByRole('button',{name:'Firewall',exact:true}).click();
 const button=name=>page.getByRole('button',{name,exact:true}),modal=page.locator('dialog.firewall-dialog'),field=name=>modal.getByLabel(name,{exact:true});
 const get=async path=>page.evaluate(async p=>{const r=await fetch(p,{cache:'no-store'});return {status:r.status,body:await r.json()}},path);
 const readRules=async()=>{
  for(const ms of [0,300,700]){
   if(ms)await new Promise(r=>setTimeout(r,ms));
   const out=await get('/api/host/firewall/rules');
   if(out.status===200)return out;
   assert.equal(out.status,409);assert.equal(out.body.error,'Another firewall request is in progress.');
  }
  throw Error('Exact read-only contention exhausted');
 };
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
 const before=await readRules();
 const cap=before.body.ruleCapabilities.routeSelectors;assert.equal(cap.available,true);assert.equal(cap.liveReloadQualified,true);
 const udpClient="import socket,sys\ns=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)\ns.bind((sys.argv[2],int(sys.argv[3])))\ns.settimeout(2)\ns.sendto(b'wf-ui-route',(sys.argv[4],int(sys.argv[5])))\nassert s.recv(64)==b'wf-ui-route'\nprint('echo')";
 for(const family of [4,6])for(const protocol of ['tcp','udp']){
  const eligible=cap.families.find(f=>f.family===family);assert.equal(eligible.available,true);
  for(const name of ['wf-route-in','wf-route-out'])assert.ok(eligible.eligibleInterfaces.some(i=>i.name===name));
  const source=family===4?'198.18.40.2':'2001:db8:40::2',destination=family===4?'198.18.41.2':'2001:db8:41::2';
  const address=family===4?destination:'['+destination+']',basePort=(family===4?30670:31670)+(protocol==='udp'?100:0);
  const probeArgs=(ns,from,port,dst)=>protocol==='tcp'?
   ['ip','netns','exec',ns,'curl','--noproxy','*','--max-time','2','--interface',from,'--local-port',String(port),'-fsS','http://'+address+':'+dst+'/']:
   ['ip','netns','exec',ns,'python3','-c',udpClient,String(family===4?2:10),from,String(port),destination,String(dst)];
  const packet=(port,dst,expected)=>{
   const args=probeArgs('wf-route-src',source,port,dst);
   if(expected)assert.ok(vm(...args).length>0,'Expected routed '+protocol+' transit');
   else assert.throws(()=>vm(...args),e=>(protocol==='tcp'?[7,28].includes(e.status):e.status===1&&/TimeoutError|ConnectionRefusedError/.test(String(e.stderr)))&&!/bind failed|failed to bind|could not bind|address already in use/i.test(String(e.stderr)),'Expected packet denial, not source bind failure');
  };
  // Independently prove the same existing TCP/UDP listener is actually alive
  // in its destination namespace before any denial can count as firewall evidence.
  assert.ok(vm(...probeArgs('wf-route-dst',destination,basePort+10,18200)).length>0);
  assert.ok(vm(...probeArgs('wf-route-dst',destination,basePort+11,18201)).length>0);
  packet(basePort,18200,false);
  await button('Add rule').click();await field('Direction').waitFor();
  await field('IP version').selectOption({label:'IPv'+family});
  await field('Direction').selectOption('route');await field('Protocol').selectOption(protocol);await field('Ingress interface').selectOption('wf-route-in');await field('Egress interface').selectOption('wf-route-out');
  await field('Source IP/CIDR').fill(source+(family===4?'/32':'/128'));
  await field('Destination IP/CIDR').fill(destination+(family===4?'/32':'/128'));
  await field('Source ports (required)').fill(basePort+':'+(basePort+5));await field('Destination ports').fill('18200');
  const response=page.waitForResponse(r=>r.url().endsWith('/changes/preview'));await button('Preview change').click();const preview=await response;assert.equal(preview.status(),200);
  const plan=await preview.json();assert.equal(plan.after.direction,'route');assert.equal(plan.after.family,family);assert.equal(plan.after.protocol,protocol);assert.equal(plan.after.inputInterface,'wf-route-in');assert.equal(plan.after.outputInterface,'wf-route-out');assert.deepEqual(plan.after.sourcePorts,[[basePort,basePort+5]]);assert.deepEqual(plan.after.destinationPorts,[[18200,18200]]);assert.deepEqual([plan.after.portStart,plan.after.portEnd],[null,null]);assert.equal(plan.after.source,source+(family===4?'/32':'/128'));assert.equal(plan.after.destination,destination+(family===4?'/32':'/128'));
  assert.deepEqual(plan.routeBindings,[{family,inputInterface:'wf-route-in',outputInterface:'wf-route-out',forwarding:true,reloadPolicyDigest:cap.reloadPolicyDigest}]);
  assert.deepEqual(plan.interfaceBindings,Object.fromEntries(eligible.eligibleInterfaces.filter(i=>['wf-route-in','wf-route-out'].includes(i.name)).map(i=>[i.name,i.index])));
  await button('Apply with rollback').waitFor();assert.equal(await button('Apply with rollback').isEnabled(),false);await modal.getByLabel(/understand the risks/).check();await button('Apply with rollback').click();
  await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button('Confirm change').isEnabled(),false);
  const command=family===4?'iptables':'ip6tables',chain=family===4?'ufw-user-forward':'ufw6-user-forward';
  const kernelArgs=[command,'-C',chain,'-i','wf-route-in','-o','wf-route-out','-p',protocol,'-m','multiport','--dports','18200','-m','multiport','--sports',basePort+':'+(basePort+5),'-s',plan.after.source,'-d',plan.after.destination,'-j','ACCEPT'];
  vm(...kernelArgs);
  packet(basePort+1,18200,true);packet(basePort+6,18200,false);packet(basePort+2,18201,false);
  vm('test','-e','/var/lib/wallforge-agent/pending.json');
  assert.notEqual(hashes(),start);
  await button('Roll back now').click();await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
  assert.equal(hashes(),start);assert.deepEqual(topology(),top);
  assert.throws(()=>vm(...kernelArgs),e=>e.status===1);vm('test','!','-e','/var/lib/wallforge-agent/pending.json');packet(basePort+3,18200,false);
 }
 assert.deepEqual(mutations,Array.from({length:4},()=>['preview','apply','rollback']).flat());
 const after=await readRules();assert.equal(after.body.snapshot,before.body.snapshot);
 console.log('PASS actual installed P2B browser IPv4/IPv6 exact typed pair, ordered bindings, kernel user-forward tuple, real peer TCP/UDP transit and adjacent negatives, explicit rollback, unchanged preimage and topology; no confirmation/replay');
}finally{await browser.close();}
