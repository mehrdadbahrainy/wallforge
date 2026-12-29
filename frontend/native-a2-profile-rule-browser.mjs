import {observePreviews,observePreviewClick} from './preview-observation.mjs';
import {observeA2,observeA2Click} from './native-a2-observation.mjs';
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
const url=new URL(process.env.WF_NATIVE_URL??'https://invalid.invalid'),ip=process.env.WF_NATIVE_GUEST_IP??'',pin=process.env.WF_NATIVE_SPKI,password=process.env.WF_NATIVE_PASSWORD,viewer=process.env.WF_NATIVE_VIEWER_PASSWORD;
// Future mandatory combined gate only, after root's actual qualified profile,
// NSS, dual-stack TCP/UDP listener and temporary relay fixture ready barrier.
assert.ok(process.env.GITHUB_ACTIONS==='true'&&process.env.WF_EXPECT_A2==='1'&&isIP(ip)===4&&(/^10\./.test(ip)||/^192\.168\./.test(ip)||/^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip))&&url.protocol==='https:'&&url.hostname==='127.0.0.1'&&url.port==='15443','Disposable native A2 GitHub Actions guest only.');
assert.match(pin??'',/^[A-Za-z0-9+/]{43}=$/);assert.ok(password?.length>=24&&viewer?.length>=24);
const vm=(...args)=>execFileSync('sudo',['multipass','exec','wf-native','--','sudo',...args],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']});
assert.equal(vm('hostname').trim(),'wf-native');
const journal='/var/lib/wallforge-agent/pending.json',disabled='/var/lib/wallforge-agent/disabled-rules.json';
const hashes=()=>vm('sha256sum','/etc/nsswitch.conf','/etc/services','/etc/ufw/applications.d/wf-a2-native','/etc/default/ufw','/etc/ufw/ufw.conf','/etc/ufw/sysctl.conf','/etc/ufw/user.rules','/etc/ufw/user6.rules');
const live=()=>[vm('iptables','-S'),vm('ip6tables','-S')];
const start=hashes(),chains=live();vm('test','!','-e',journal);vm('test','!','-e',disabled);
const udp="import socket,sys;s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM);s.settimeout(2);s.sendto(b'wf-a2-browser',(sys.argv[2],int(sys.argv[3])));assert s.recv(64)==b'wf-a2-browser'";
const packet=(family,proto,port=18080)=>{const addr=family===4?'198.18.0.1':'2001:db8:31::1';try{if(proto==='tcp')vm('ip','netns','exec','wf-peer','curl','--noproxy','*','--max-time','2','-fsS',family===4?`http://${addr}:${port}/`:`http://[${addr}]:${port}/`);else vm('ip','netns','exec','wf-peer','python3','-c',udp,family===4?'2':'10',addr,String(port));return true;}catch(e){if(proto==='tcp'&&[7,28].includes(e.status))return false;if(proto==='udp'&&typeof e.status==='number'&&e.status!==0&&/TimeoutError|ConnectionRefusedError/.test(String(e.stderr??'')))return false;throw e;}};
const kernel=(r)=>{const v6=r.family===6,tag="'dapp_"+r.applicationProfile.replaceAll(' ','%20')+"'",table=v6?'ip6tables':'iptables',chain=v6?'ufw6-user-input':'ufw-user-input';
 const args=[table,'-C',chain,'-p',r.protocol,'-s',r.source,'-d',r.destination,'--dport','18080','-m','comment','--comment',tag,'-j',r.action==='allow'?'ACCEPT':'DROP'];vm(...args);
 const file=vm('cat',v6?'/etc/ufw/user6.rules':'/etc/ufw/user.rules');assert.equal(file.split(' '+r.applicationProfile.replaceAll(' ','%20')+' - in').length-1,1);
 assert.equal(live()[v6?1:0].split('\n').filter(l=>l.includes('dapp_'+r.applicationProfile.replaceAll(' ','%20'))).length,1);
};
const browser=await chromium.launch({headless:true,args:[`--ignore-certificate-errors-spki-list=${pin}`,'--no-proxy-server']});
try {
 const page=await browser.newPage({viewport:{width:1280,height:800}}),reads=[],mutations=[];let appliedId=null;
 await observePreviews(page);await observeA2(page);
 page.on('request',req=>{const p=new URL(req.url());if(p.pathname.endsWith('/firewall/application-profiles'))reads.push({method:req.method(),hasQuery:!!p.search,hasBody:req.postData()!==null});if(p.pathname.startsWith('/api/host/')&&req.method()!=='GET')mutations.push(p.pathname);});
 const button=name=>page.getByRole('button',{name,exact:true}),modal=page.locator('dialog.firewall-dialog'),field=name=>modal.getByLabel(name,{exact:true});
 const ready=()=>page.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent.trim()==='Add rule'&&!b.disabled));
 const login=async(name,pw)=>{await page.locator('#loginName').fill(name);await page.locator('#loginPassword').fill(pw);await button('Sign in').click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();await button('Firewall').click();};
 const read=async()=>{const c=(await observeA2Click(page,'catalogue',button('Read eligible profiles'))).response;assert.equal(c.available,true);await modal.getByText(/Verified catalogue:/).waitFor();return c;};
 const preview=async(expected,operation)=>{const p=(await observePreviewClick(page,button('Preview change'))).response;assert.equal(p.operation,operation);assert.deepEqual(p.after,expected);assert.ok(p.protectedPorts.includes(22)&&p.protectedPorts.includes(5443)&&!p.protectedPorts.includes(18080));return p;};
 const apply=async(p)=>{const a=button(p.operation==='delete'?'Delete with rollback':'Apply with rollback');await a.waitFor();assert.equal(await a.isEnabled(),false);await modal.getByLabel(/understand the risks/).check();const observed=await observeA2Click(page,'apply',a);assert.equal(observed.request.changeId,p.changeId);const pending=observed.response;assert.equal(pending.changeId,p.changeId);assert.equal(appliedId,null);appliedId=p.changeId;assert.deepEqual(pending.resultRule,p.after);assert.deepEqual(pending.selectedRule,p.selectedRule);await page.getByText(/Confirmation pending/).waitFor();assert.equal(await button(p.operation==='delete'?'Confirm deletion':'Confirm change').isEnabled(),false);return pending;};
 const resolveChange=async(keep,del=false)=>{const op=keep?'confirm':'rollback';if(keep)await modal.getByLabel(/verified external connectivity/).check();const observed=await observeA2Click(page,op,button(keep?(del?'Confirm deletion':'Confirm change'):'Roll back now'));assert.equal(observed.request.changeId,appliedId);assert.equal(observed.response.pending,false);appliedId=null;await ready();};
 await page.goto(url.href);await login('wf-a2-browser-admin',password);await ready();
 for(const [family,proto] of [[4,'tcp'],[6,'udp']]){
  assert.equal(packet(family,proto),false);await button('Add rule').click();await field('Source IP/CIDR').waitFor();
  if(family===6)await field('IP version').selectOption({label:'IPv6'});
  const c=await read(),name='WF A2 Native '+proto.toUpperCase(),item=c.items.find(r=>r.name===name);assert.ok(item?.available);
  assert.deepEqual(item.numericExpansion,[{protocol:proto,ports:[[18080,18080]],implicitProtocol:false}]);
  assert.equal(await field('Installed profile').locator('option[value="WF A2 Native Group"]').count(),0);
  await field('Installed profile').selectOption(name);assert.equal(await button('Preview change').isEnabled(),false);
  const r={family,action:'allow',protocol:proto,source:family===4?'198.18.0.2/32':'2001:db8:31::2/128',destination:family===4?'198.18.0.1/32':'2001:db8:31::1/128',portStart:18080,portEnd:18080,applicationProfile:name,profileDefinitionSha256:item.definitionSha256,profileSourceSha256:item.sourceSha256};
  await field('Source IP/CIDR').fill(r.source);await field('Destination IP/CIDR').fill(r.destination);
  assert.equal(await field('Direction').count(),0);assert.equal(await field('Per-rule logging').count(),0);
  const created=await preview(r,'create');await apply(created);kernel(r);assert.equal(packet(family,proto),true);assert.equal(packet(family,proto,18081),false);await resolveChange(true);
  await page.getByText('Native profile: '+name,{exact:true}).waitFor();assert.equal(await button('Disable UFW').isEnabled(),false);
  const order=created.logicalPosition,prior=hashes(),priorLive=live();
  await button('Edit rule '+order).click();await field('Action').waitFor();assert.equal(await button('Preview change').isEnabled(),false);await read();await field('Action').selectOption('deny');
  const deny={...r,action:'deny'},edited=await preview(deny,'update');assert.deepEqual(edited.selectedRule,r);assert.equal(edited.logicalPosition,order);await apply(edited);kernel(deny);assert.equal(packet(family,proto),false);await resolveChange(false);assert.equal(hashes(),prior);assert.deepEqual(live(),priorLive);kernel(r);assert.equal(packet(family,proto),true);
  await button('Disable rule '+order).click();await read();const dis=await preview(null,'rule-disable');await apply(dis);assert.equal(packet(family,proto),false);await resolveChange(true);const desired=vm('sha256sum',disabled);
  await button('Enable rule '+order).click();await read();const en=await preview(r,'rule-enable');await apply(en);kernel(r);assert.equal(packet(family,proto),true);await resolveChange(false);assert.equal(vm('sha256sum',disabled),desired);assert.equal(packet(family,proto),false);
  await button('Enable rule '+order).click();await read();const en2=await preview(r,'rule-enable');await apply(en2);await resolveChange(true);vm('test','!','-e',disabled);kernel(r);
  await button('Delete rule '+order).click();await read();const del=await preview(null,'delete');assert.deepEqual(del.selectedRule,r);await apply(del);assert.equal(packet(family,proto),false);await resolveChange(true,true);
  assert.equal(hashes(),start);assert.deepEqual(live(),chains);vm('test','!','-e',journal);vm('test','!','-e',disabled);
 }
 const beforeReads=reads.length;await button('Sign out').click();await login('wf-a2-browser-viewer',viewer);await page.getByRole('heading',{name:/UFW rules/}).waitFor();assert.equal(await button('Add rule').count(),0);assert.equal(reads.length,beforeReads);
 assert.equal(reads.length,12);assert.ok(reads.every(r=>r.method==='GET'&&r.hasQuery===false&&r.hasBody===false));assert.deepEqual(mutations,Array.from({length:2},()=>['confirm','rollback','confirm','rollback','confirm','confirm'].flatMap(op=>['preview','apply',op])).flat().map(op=>'/api/host/firewall/changes/'+op));assert.equal(appliedId,null);assert.equal(hashes(),start);assert.deepEqual(live(),chains);
 console.log('PASS actual installed native A2 profile rule browser: IPv4 TCP/IPv6 UDP exact profile digests, native tags/selector/packet/adjacent, update and durable rollback, desired enable/disable, exact deletion/baseline, viewer role, no profile definition writes.');
}finally{await browser.close();}
