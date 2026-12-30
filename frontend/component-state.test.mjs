import '@angular/compiler';
import {fixtureSession,refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
import ts from 'typescript';
import { readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import assert from 'node:assert/strict';
import { of, throwError, firstValueFrom, Observable } from 'rxjs';
import { HttpErrorResponse } from '@angular/common/http';

const source = process.env.WF_COMPONENT_SOURCE || 'src/app/app.component.ts';
const cache = resolve('.wallforge-component-tests');
await mkdir(cache, { recursive: true });
const output = resolve(cache, 'component.mjs');
const componentFiles=['account-presentation.component','firewall-editor-presentation.component','firewall-review-presentation.component','firewall-rule-presentation','ufw-profile-rule-picker.component','ufw-qualified-versions','ufw-status-details','ufw-status-details.component','ufw-profile-catalogue','ufw-application-profiles.component','firewall-workspace.component','header-environment.component','firewall-preview-details.component','session-lifecycle','safe-apply.component','safe-apply-history.component','service-management.component','local-inventory.component','recent-activity.component','host-overview.component','storage.component','host-summary.component','workspace-navigation.component','page-heading.component','service-unit-view','apt-catalogue.component','package-transactions.component','service-reads','service-journal-view','firewall-rules-view','firewall-rules-table.component','firewall-rule-editor.component','firewall-snapshot-details.component','firewall-port-input','firewall-rule-inventory'];
for(const name of componentFiles){
  let moduleSource=ts.transpileModule(await readFile('src/app/'+name+'.ts','utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ES2022,experimentalDecorators:true}}).outputText;
  for(const dependency of componentFiles)moduleSource=moduleSource.replace("'./"+dependency+"'","'./"+dependency+".mjs'");
  await writeFile(resolve(cache,name+'.mjs'),moduleSource);
}
let appModule=ts.transpileModule(await readFile(source, 'utf8'), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022, experimentalDecorators: true }
}).outputText;
for(const name of componentFiles)appModule=appModule.replace("'./"+name+"'","'./"+name+".mjs'");
await writeFile(output,appModule);
let passes = 0, failures = 0;
try {
  const { AppComponent } = await import(pathToFileURL(output).href);
  const {SessionLifecycle,validSession}=await import(pathToFileURL(resolve(cache,'session-lifecycle.mjs')).href);
  async function test(name, fn) {
    try { await fn(); passes++; console.log('PASS '+name); }
    catch(e) { failures++; console.log('FAIL '+name+': '+e.message); }
  }
  const {validNormalizedRule,rowActionAllowed,validLifecycle,ruleNumber,protocolOptions,editableRule,validPortSet,sameRule,samePortSelectors,sameScope,validBindings,sameRouteNetworks,validComment,sameAnnotations,hasAnnotations,hasProfile,sameProfile,profileProofMatches,profileInventoryBlocked,exactProtected,bindingKey}=await import(pathToFileURL(resolve(cache,'firewall-rules-view.mjs')).href);
  const {filterRules,snapshotChanges,ruleDescription}=await import(pathToFileURL(resolve(cache,'firewall-rule-presentation.mjs')).href);
  const {validRuleSnapshot,validCapabilities,previewBindingsMatch}=await import(pathToFileURL(resolve(cache,'firewall-rule-inventory.mjs')).href);
  const {parsePortSelector}=await import(pathToFileURL(resolve(cache,'firewall-port-input.mjs')).href);
  const {ruleRow,ruleSnapshot}=await import('./firewall-fixture.mjs');
  const {validStatusDetails,parseStatusDetails}=await import(pathToFileURL(resolve(cache,'ufw-status-details.mjs')).href);
  const d1=JSON.parse(await readFile('status-details-fixture.json','utf8'));
  await test('D1 exact reviewed backend typed status details, configured versus observed and no effective policy inference',()=>{
    for(const [name,value] of Object.entries(d1)){assert.equal(validStatusDetails(value),true,name);assert.deepEqual(parseStatusDetails(JSON.stringify(value)),value);}
    assert.deepEqual(d1.active.configuration,{enabled:true,ipv6:true,logging:'low',incoming:'deny',outgoing:'allow',routed:'deny',application:'skip',manageBuiltins:false});
    assert.equal(d1.active.agreement,'matches');assert.equal(d1.inactive.observedManagedStatus,'inactive');assert.equal(d1.mismatch.agreement,'mismatch');
    assert.equal(d1.pending.observedManagedStatus,'unknown');assert.equal(d1.pending.configurationStatus,'known');assert.equal(d1.pending.effectivePolicy,'not-inspected');
    assert.equal(d1.changed.configuration,null);assert.equal(d1.changed.observedUfwVersion,null);assert.equal(JSON.stringify(d1).includes('secret diagnostic'),false);
  });
  await test('D1 malformed and contradictory status details fail closed',()=>{
    const a=d1.active;
    for(const patch of [{readOnly:false},{manageable:true},{effectivePolicy:'allow'},{observationSource:'raw'},{observedUfwVersion:'other'},{observedManagedStatus:'unknown'},{agreement:'mismatch'},{configurationStatus:'unavailable'},{configuration:null},{issues:['managed-status-unavailable']},{issues:['raw']},{raw:'secret'},{configuration:{...a.configuration,enabled:'yes'}},{configuration:{...a.configuration,logging:'debug'}},{configuration:{...a.configuration,incoming:'skip'}},{configuration:{...a.configuration,path:'/etc/shadow'}}])assert.equal(validStatusDetails({...a,...patch}),false,JSON.stringify(patch));
    for(const bad of [{...d1.pending,issues:[]},{...d1.pending,agreement:'matches'},{...d1.changed,observedUfwVersion:'0.36.2-6'},{...d1.configurationUnavailable,observedUfwVersion:null},{...d1.unknown,issues:['pending-change-observation-deferred','managed-status-unavailable']},null,[]])assert.equal(validStatusDetails(bad),false);
    assert.equal(parseStatusDetails(' '.repeat(2049)),null);assert.equal(parseStatusDetails('{bad'),null);
  });
  const {validProfileCatalogue,parseProfileResponse}=await import(pathToFileURL(resolve(cache,'ufw-profile-catalogue.mjs')).href);
  const a2=JSON.parse(await readFile('a2-integrated-profile-rule-fixture.json','utf8'));
  await test('A2 actual backend-derived exact singleton catalogue binding, inventory, preview, pending and all lifecycle',()=>{
    assert.equal(validProfileCatalogue(a2.catalogue),true);
    for(const k of ['initial','unqualified','drift','opaque'])assert.equal(validRuleSnapshot(a2[k]),true,k);
    assert.equal(profileInventoryBlocked(a2.drift),true);assert.equal(profileInventoryBlocked(a2.opaque),true);
    for(const value of Object.values(a2.mixed))assert.equal(validRuleSnapshot(value),true);
    assert.equal(a2.mixed.activeProfile.ruleCapabilities.annotationSelectors.available,false);assert.equal(a2.mixed.activeProfile.ruleCapabilities.routeSelectors.available,false);
    assert.equal(a2.mixed.activeRoute.ruleCapabilities.applicationProfileSelectors.available,false);
    const opposite=a2.mixed.disabledProfileActiveAnnotation;assert.equal(profileInventoryBlocked(opposite),false);assert.equal(rowActionAllowed(opposite.rules[1],'rule-enable',true),false);assert.equal(rowActionAllowed(opposite.rules[2],'update',true),true);
assert.equal(profileInventoryBlocked(a2.initial),false);
    assert.equal(a2.initial.ruleCapabilities.applicationProfileSelectors.catalogSha256,a2.catalogue.catalogSha256);
    const proof={catalogSha256:a2.catalogue.catalogSha256,protectedPorts:a2.catalogue.protectedPorts,bindings:Object.values(a2.context.profiles)};
    assert.equal(proof.bindings.length,2);
    for(const key of ['tcp','udp','v6']){const r=a2[key];assert.equal(validNormalizedRule(r),true);assert.equal(editableRule(r,a2.initial.ruleCapabilities),true);assert.equal(editableRule(r,a2.unqualified.ruleCapabilities),false);assert.equal(profileProofMatches(r,proof,a2.initial.ruleCapabilities),true);assert.equal(profileProofMatches(r,{...proof,catalogSha256:a2.changed.catalogSha256},a2.initial.ruleCapabilities),false);}
    for(const k of ['create','edit','disable','enable','discard','restore','delete','create6']){const x=a2[k];assert.equal(validRuleSnapshot(x.before),true,k+' before');assert.equal(validRuleSnapshot(x.after),true,k+' after');assert.equal(validLifecycle({...x.preview,resultRule:x.preview.after}),true,k+' preview');assert.equal(validLifecycle(x.pending),true,k+' pending');assert.equal(bindingKey(x.preview),bindingKey(x.pending));assert.equal(exactProtected(x.preview.protectedPorts,x.pending.protectedPorts),true);}
    const row=a2.create.after.rules[1];assert.equal(rowActionAllowed(row,'update',true),true);assert.match(ruleDescription(row.rule),/Native application profile WF A2 Probe TCP.*Definition/);assert.equal(filterRules(a2.create.after.rules,'WF A2 Probe TCP','','','').length,1);
  });
  await test('A2 malformed profile scope/digests, protected selectors, lifecycle and cap fail closed',()=>{
    const r=a2.tcp,c=a2.initial.ruleCapabilities,cap=c.applicationProfileSelectors,p=a2.create.pending;
    for(const patch of [{applicationProfile:'all'},{applicationProfile:'bad;cmd'},{profileDefinitionSha256:'A'.repeat(64)},{profileSourceSha256:null},{portEnd:18082},{source:'0.0.0.0/0'},{destination:'::/0'},{source:'2001:db8::1/128'},{protocol:'any'},{direction:'out',interface:null},{direction:'in',interface:'eth0'},{sourcePorts:[],destinationPorts:[[18080,18080]]},{logMode:'none',comment:null},{unexpected:'raw'}])assert.equal(validNormalizedRule({...r,...patch}),false,JSON.stringify(patch));
    for(const key of ['applicationProfile','profileDefinitionSha256','profileSourceSha256']){const bad={...r};delete bad[key];assert.equal(validNormalizedRule(bad),false,key);}
    for(const patch of [{profileDefinitionWrites:true},{singleDestinationPort:false},{directions:['in','out']},{catalogSha256:null},{protocols:['tcp','udp','any']},{unexpected:'raw'}])assert.equal(validCapabilities({...c,applicationProfileSelectors:{...cap,...patch}}),false,JSON.stringify(patch));
    for(const bad of [{...p,operation:'invented'},{...p,operation:undefined},{...p,protectedPorts:[22,18080,5443]},{...p,protectedPorts:[22]},{...p,protectedPorts:[22,5443,5443]},{...p,resultRule:{...r,profileSourceSha256:undefined}},{...a2.edit.pending,resultRule:{...a2.edit.pending.resultRule,applicationProfile:undefined}}])assert.equal(validLifecycle(bad),false,JSON.stringify(bad));
    assert.equal(sameRule(r,{...r,applicationProfile:'WF Other'}),false);assert.equal(sameProfile(r,{...r,profileSourceSha256:'0'.repeat(64)}),false);
    const proof={catalogSha256:a2.catalogue.catalogSha256,protectedPorts:[...a2.catalogue.protectedPorts,18080],bindings:Object.values(a2.context.profiles)};
    assert.equal(profileProofMatches(r,proof,c),false);
    assert.equal(validRuleSnapshot({...a2.create.after,ruleCapabilities:a2.unqualified.ruleCapabilities}),false);
    // A disabled, unqualified stored profile is read-only itself; it must
    // not block deleting an independently qualified active annotation.
    const inactive=structuredClone(a2.disable.after);inactive.ruleCapabilities.applicationProfileSelectors.available=false;inactive.rules[1].manageable=false;
    assert.equal(validRuleSnapshot(inactive),true);assert.equal(profileInventoryBlocked(inactive),false);assert.equal(rowActionAllowed(inactive.rules[1],'rule-enable',true),false);
    const contradictory=structuredClone(a2.create.after);contradictory.ruleCapabilities.annotationSelectors={available:true,logModes:['none','log','log-all'],commentMaxUtf8Bytes:96,protocols:['tcp','udp'],directions:['in','out'],rateLimitPerMinute:3,rateLimitBurst:10,commentMetadataOnly:true};
    assert.equal(validRuleSnapshot(contradictory),false);

  });
  const a1=JSON.parse(await readFile('application-profile-fixture.json','utf8'));
  await test('A1 exact immutable backend catalogue contract remains bounded, read-only and explicit about unavailable/opaque definitions',()=>{
    for(const key of ['qualified','empty','dbNss','untrusted','serviceUnavailable','protectionUnavailable','changed','versionMismatch'])assert.equal(validProfileCatalogue(a1[key]),true,key);
    assert.deepEqual(parseProfileResponse(JSON.stringify(a1.qualified)),a1.qualified);
    assert.equal(parseProfileResponse('x'.repeat(400001)),null);assert.equal(parseProfileResponse('{invalid'),null);
    const rows=a1.qualified.items,by=name=>rows.find(r=>r.name===name);
    assert.deepEqual(by('WF Safe').numericExpansion,[{protocol:'tcp',ports:[[18080,18080]],implicitProtocol:false},{protocol:'udp',ports:[[18082,18084]],implicitProtocol:false}]);
    assert.equal(by('WF Safe').available,true);assert.equal(by('WF Safe').activeRuleStatus,'not-inspected');assert.equal(by('WF Safe').manageable,false);
    for(const [name,reason] of [['WF Protected','protected-port'],['WF Broad','broad-ports'],['WF Named','named-or-unsupported-port'],['WF Implicit','implicit-protocol'],['WF Overlap','duplicate-or-overlapping-components'],['WF Inherited','inherited-defaults'],['WF Service','named-service-collision'],['WF Duplicate','duplicate-profile-name'],['WF Case','ambiguous-profile-case'],['WF Control','unverified-profile-text']]){assert.equal(by(name).available,false);assert.ok(by(name).reasons.includes(reason),name);}
    assert.equal(by('WF Broad').numericExpansion,null);assert.equal(by('WF Named').numericExpansion,null);
    assert.deepEqual(by('WF Implicit').numericExpansion.map(x=>x.protocol),['tcp','udp']);
    assert.equal(rows.filter(r=>r.name==='WF Duplicate').length,2);
    assert.equal(a1.dbNss.available,false);assert.equal(a1.dbNss.catalogSha256,null);assert.ok(a1.dbNss.items.every(r=>!r.available));
    assert.equal(a1.changed.items.length,0);
    assert.equal(validProfileCatalogue(a1.dockerQualified,'docker-writable-lab'),true);
    assert.equal(validProfileCatalogue(a1.qualified,'docker-writable-lab'),false);
    assert.equal(parseProfileResponse(JSON.stringify(a1.qualified),'docker-writable-lab'),null);
    const dockerRow=a1.dockerQualified.items.find(r=>r.name==='WF Docker Management');
    assert.equal(dockerRow.available,false);assert.ok(dockerRow.reasons.includes('protected-port'));
    assert.equal(validProfileCatalogue({...a1.dockerQualified,protectedPorts:[22,5443],items:a1.dockerQualified.items.map(r=>r===dockerRow?{...r,available:true,reasons:[]}:r)},'docker-writable-lab'),false);
    assert.equal(validProfileCatalogue({...a1.dockerQualified,items:a1.dockerQualified.items.map(r=>r===dockerRow?{...r,available:true,reasons:[]}:r)},'docker-writable-lab'),false);
    for(const bad of [{...a1.dbNss,serviceSourceSha256:'a'.repeat(64)},{...a1.serviceUnavailable,serviceSourceSha256:'a'.repeat(64)},{...a1.protectionUnavailable,protectedPorts:[22,5443]}])assert.equal(validProfileCatalogue(bad),false);

  });
  await test('A1 malformed, contradictory, oversized and invented profile response fails closed',()=>{
    const c=a1.qualified;const row=c.items.find(r=>r.name==='WF Safe');
    for(const patch of [{manageable:true},{readOnly:false},{catalogSha256:null},{serviceSourceSha256:null},{available:false},{protectedPorts:[]},{protectedPorts:[22,22,5443]},{items:Array(129).fill(row)},{issues:['unknown-issue']},{unexpected:'raw'}])assert.equal(validProfileCatalogue({...c,...patch}),false,JSON.stringify(patch).slice(0,120));
    for(const patch of [{manageable:true},{readOnly:false},{activeRuleStatus:'active'},{sourceFile:'../shadow'},{sourceFile:'profile\n'},{sourceSha256:'a'.repeat(65)},{definitionSha256:'no'},{name:'all'},{title:'x'.repeat(129)},{description:'a\u202e'},{declaredPorts:'80/tcp'},{numericExpansion:[{protocol:'tcp',ports:[[22,22]],implicitProtocol:false}]},{numericExpansion:null},{reasons:['protected-port']},{available:false},{unknown:'raw'}])assert.equal(validProfileCatalogue({...c,items:c.items.map(r=>r===row?{...r,...patch}:r)}),false,JSON.stringify(patch));
    const dupe=c.items.find(r=>r.name==='WF Duplicate');
    assert.equal(validProfileCatalogue({...c,items:c.items.map(r=>r===dupe?{...r,available:true,reasons:[]}:r)}),false);
    const conflictingSource={...row,name:'WF Different',sourceSha256:'c'.repeat(64)};assert.equal(validProfileCatalogue({...c,items:[...c.items,conflictingSource]}),false);
    assert.equal(validProfileCatalogue({...a1.dbNss,items:a1.dbNss.items.map((r,i)=>i===0?{...r,available:true}:r)}),false);
  });
  const contracts=JSON.parse(await readFile('protocol-capability-fixture.json','utf8'));
  await test('Jammy exact UFW qualification preserves typed inventory, A1 and D1 while excluding VRRP',()=>{
    const version='0.36.1-4ubuntu0.1',noble=contracts.qualified;
    const jammy={...noble,qualifiedUfwVersion:version,observedUfwVersion:version,protocols:noble.protocols.map(p=>p.protocol==='vrrp'?{...p,available:false}:p)};
    assert.equal(validCapabilities(jammy),true);
    assert.deepEqual(protocolOptions(jammy,4).map(x=>x.protocol),['tcp','udp','any','ipv6','esp','ah','igmp','gre']);
    assert.deepEqual(protocolOptions(jammy,6).map(x=>x.protocol),['tcp','udp','any','esp','ah','gre']);
    const vrrp={...ruleRow(1).rule,protocol:'vrrp',portStart:null,portEnd:null};
    assert.equal(editableRule(vrrp,noble),true);assert.equal(editableRule(vrrp,jammy),false);
    const row={...ruleRow(1),protocol:'vrrp',destinationPort:null,sourcePort:null,rule:vrrp};
    const snapshot={...ruleSnapshot([row]),ruleCapabilities:jammy};
    assert.equal(validRuleSnapshot(snapshot),false);
    assert.equal(validRuleSnapshot({...snapshot,rules:[{...row,manageable:false}]}),true);
    for(const bad of [{...jammy,protocols:noble.protocols},{...jammy,qualifiedUfwVersion:noble.qualifiedUfwVersion},{...jammy,observedUfwVersion:'0.36.1-4build1'},{...jammy,observedUfwVersion:version+'+local'},{...noble,qualifiedUfwVersion:version}])assert.equal(validCapabilities(bad),false);
    const unqualified={...contracts.mismatch,observedUfwVersion:'0.36.1-4build1'};
    assert.equal(validCapabilities(unqualified),true);assert.deepEqual(protocolOptions(unqualified,4).map(x=>x.protocol),['tcp','udp']);
    for(const value of Object.values(d1).filter(v=>v.observedUfwVersion===noble.observedUfwVersion)){
      assert.equal(validStatusDetails({...value,observedUfwVersion:version}),true);
      assert.equal(validStatusDetails({...value,observedUfwVersion:version+'+local'}),false);
    }
    assert.equal(validStatusDetails({...d1.unqualified,observedUfwVersion:version}),false);
    for(const value of Object.values(a1).filter(v=>v.observedUfwVersion===noble.observedUfwVersion&&v!==a1.dockerQualified)){
      assert.equal(validProfileCatalogue({...value,qualifiedUfwVersion:version,observedUfwVersion:version}),true);
      assert.equal(validProfileCatalogue({...value,qualifiedUfwVersion:version,observedUfwVersion:version+'+local'}),false);
      assert.equal(validProfileCatalogue({...value,observedUfwVersion:version}),false);
    }
    assert.equal(validProfileCatalogue({...a1.versionMismatch,observedUfwVersion:'0.36.1-4build1'}),true);
    assert.equal(validProfileCatalogue({...a1.versionMismatch,qualifiedUfwVersion:version}),false);
  });
  await test('P0 capability discovery is exact, old backend remains TCP/UDP and mismatch disables expansion',()=>{
    for(const c of [contracts.qualified,contracts.mismatch,contracts.missingVersion])assert.equal(validCapabilities(c),true);
    assert.deepEqual(protocolOptions(undefined,4).map(x=>x.protocol),['tcp','udp']);
    assert.deepEqual(protocolOptions(contracts.mismatch,6).map(x=>x.protocol),['tcp','udp']);
    assert.deepEqual(protocolOptions(contracts.qualified,6).map(x=>x.protocol),['tcp','udp','any','esp','ah','gre','vrrp']);
    assert.equal(protocolOptions(contracts.qualified,4).length,9);
    for(const bad of [{...contracts.qualified,observedUfwVersion:'bad'},{...contracts.qualified,protocols:[...contracts.qualified.protocols,{protocol:'sctp',families:[4,6],selector:'portless',available:true}]},{...contracts.qualified,protocols:contracts.qualified.protocols.map(p=>p.protocol==='igmp'?{...p,families:[4,6]}:p)}])assert.equal(validCapabilities(bad),false);
  });
  await test('P0 rule schema rejects unsupported family, non-null portless bounds, Any range and broad control',()=>{
    const base=ruleRow(1).rule,cap=contracts.qualified;
    const any={...base,protocol:'any',portStart:18080,portEnd:18080},esp={...base,protocol:'esp',portStart:null,portEnd:null};
    assert.equal(editableRule(any,cap),true);assert.equal(editableRule(any,undefined),false);
    assert.equal(validNormalizedRule({...any,portEnd:18081}),false);assert.equal(validNormalizedRule({...esp,portStart:5}),false);
    assert.equal(editableRule(esp,cap),true);assert.equal(editableRule({...esp,family:6,protocol:'igmp'},cap),false);
    assert.equal(validNormalizedRule({...esp,protocol:'sctp'}),false);assert.equal(editableRule({...any,portStart:null,portEnd:null},cap),false);
    assert.match(ruleDescription(esp),/ESP.*No port selector/);assert.match(ruleDescription(any),/Any \(TCP \+ UDP\).*port 18080/);
    const portlessRow={...ruleRow(1),protocol:'esp',destinationPort:null,sourcePort:null,rule:esp};
    const snap={...ruleSnapshot([portlessRow]),ruleCapabilities:cap};assert.equal(validRuleSnapshot(snap),true);
    assert.equal(validRuleSnapshot({...snap,ruleCapabilities:contracts.mismatch}),false);
    assert.equal(validRuleSnapshot({...snap,rules:[{...portlessRow,manageable:false}],ruleCapabilities:contracts.mismatch}),true);
    const disabled={...portlessRow,enabled:false,position:null,logicalPosition:1,manageable:false};
    assert.equal(validRuleSnapshot({...snap,toggleSupported:true,rules:[disabled],ruleCapabilities:contracts.mismatch}),true);
    const broad={...portlessRow,protocol:'any',destinationPort:'any',protected:true,rule:{...any,portStart:null,portEnd:null}};
    assert.equal(validRuleSnapshot({...snap,rules:[broad]}),true);
    assert.equal(rowActionAllowed(broad,'delete',true),false);
    assert.equal(validRuleSnapshot({...snap,rules:[{...broad,protected:false}]}),false);
    assert.equal(validRuleSnapshot({...snap,rules:[{...portlessRow,destinationPort:'443'}]}),false);
  });
  const p1=JSON.parse(await readFile('port-selector-fixture.json','utf8'));
  await test('P1 exact native numeric lists canonicalize and count UFW units, reject invalid inputs',()=>{
    assert.deepEqual(parsePortSelector('3000, 1001:1002,2000-2001',false),{ports:[[1001,1002],[2000,2001],[3000,3000]],units:5,error:''});
    assert.deepEqual(parsePortSelector(' ',true),{ports:[],units:0,error:''});assert.equal(parsePortSelector('',false).ports,null);
    for(const bad of ['22,ssh','1.2','1e3','1,,2','20:10','0','65536','-1','1:4,3:5','3,3',Array.from({length:16},(_,i)=>i+100).join(','),'1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16'])assert.equal(parsePortSelector(bad,false).ports,null,bad);
    assert.equal(parsePortSelector(Array.from({length:15},(_,i)=>i+60000).join(','),false).units,15);
    assert.equal(validPortSet([[1,2],[3,3]]),true);assert.equal(validPortSet([[3,4],[1,2]]),false);assert.equal(validPortSet([[2,3],[3,4]]),false);
  });
  await test('P1 capability and authoritative row exact source/destination selectors, broad/mismatch protected',()=>{
    assert.equal(validCapabilities(p1.qualified),true);assert.equal(validCapabilities(p1.mismatch),true);
    assert.equal(validCapabilities({...p1.qualified,portSelectors:{...p1.qualified.portSelectors,maxUnitsPerSelector:16}}),false);
    assert.equal(validCapabilities({...p1.qualified,portSelectors:{...p1.qualified.portSelectors,protocols:['tcp,udp']}}),false);
    assert.equal(validCapabilities({...p1.qualified,protocols:p1.qualified.protocols.map(p=>({...p,families:p.families.map(String)}))}),false);
    const rows=p1.authoritativeRows,r=rows[1],broad=rows[2],many=rows[3];
    assert.equal(validRuleSnapshot({...ruleSnapshot(rows),ruleCapabilities:p1.qualified}),true);assert.ok(many.destinationPort.length>64);
    assert.equal(editableRule(r.rule,p1.qualified),true);assert.equal(editableRule(r.rule,p1.mismatch),false);assert.equal(editableRule(r.rule,undefined),false);
    assert.equal(editableRule(broad.rule,p1.qualified),false);assert.equal(rowActionAllowed(broad,'delete',true),false);
    assert.equal(validRuleSnapshot({...ruleSnapshot(rows.map((x,i)=>i===1||i===3?{...x,manageable:false}:x)),ruleCapabilities:p1.mismatch}),true);
    assert.equal(validRuleSnapshot({...ruleSnapshot(rows.map((x,i)=>i===1?{...x,sourcePort:'1'}:x)),ruleCapabilities:p1.qualified}),false);
    assert.equal(validRuleSnapshot({...ruleSnapshot(rows.map((x,i)=>i===2?{...x,protected:false}:x)),ruleCapabilities:p1.qualified}),false);
    for(const bad of [{...r.rule,protocol:'any'},{...r.rule,portStart:9},{...r.rule,sourcePorts:null},{...r.rule,sourcePorts:[],destinationPorts:[[4,4]]},{...r.rule,sourcePorts:[[9,8]]},{...r.rule,destinationPorts:[[10,11],[11,12]]}])assert.equal(validNormalizedRule(bad),false);
    assert.equal(validNormalizedRule(broad.rule),true);assert.equal(validNormalizedRule(many.rule),true);
    assert.match(ruleDescription(r.rule),/Source ports 1001:1002,3000.*Destination ports 18080,19000:19002/);
  });
  await test('P1 pending exact type guards compare both source and destination and reject malformed lifecycle',()=>{
    const r=p1.authoritativeRows[1].rule,changed={...r,sourcePorts:[[1001,1001]]},bad={...r,sourcePorts:'not an array'};
    assert.equal(sameRule(r,structuredClone(r)),true);assert.equal(samePortSelectors(r,changed),false);assert.equal(sameRule(r,bad),false);
    const pending={operation:'rule-enable',selectedRule:r,resultRule:r,logicalPosition:2,desiredTransition:{before:'disabled',after:'active'}};
    assert.equal(validLifecycle(pending),true);assert.equal(validLifecycle({...pending,resultRule:changed}),false);assert.equal(validLifecycle({...pending,resultRule:bad}),false);
    assert.equal(validLifecycle({operation:'create',resultRule:p1.authoritativeRows[2].rule}),false);
  });
  const p2=JSON.parse(await readFile('direction-capability-fixture.json','utf8'));
  await test('P2A exact capability and scope gates reject route, unavailable or invented interfaces',()=>{
    for(const c of Object.values(p2))assert.equal(validCapabilities(c),true);
    for(const patch of [{routeAvailable:true},{outboundRequiresBothPorts:false},{directions:['in','out','route']},{interfaces:[{name:'lo',index:1}]},{interfaces:[{name:'eth0',index:2},{name:'eth1',index:2}]},{interfaces:[{name:'eth0',index:2},{name:'eth0',index:3}]}])assert.equal(validCapabilities({...p2.qualified,directionSelectors:{...p2.qualified.directionSelectors,...patch}}),false);
    const base=ruleRow(1).rule,scoped={...base,direction:'in',interface:'eth0'},out={...base,direction:'out',interface:'wf-test',portStart:null,portEnd:null,sourcePorts:[[20001,20001]],destinationPorts:[[20002,20002]]};
    assert.equal(editableRule(scoped,p2.qualified),true);assert.equal(editableRule(scoped,p2.mismatch),false);assert.equal(editableRule(scoped,p2.noInterfaces),false);
    assert.equal(editableRule({...scoped,interface:'other'},p2.qualified),false);assert.equal(validNormalizedRule({...scoped,interface:'lo'}),false);assert.equal(validNormalizedRule({...base,direction:'in',interface:null}),false);assert.equal(validNormalizedRule({...base,direction:'out'}),false);
    assert.equal(editableRule(out,p2.qualified),true);assert.equal(editableRule({...base,direction:'out',interface:null},p2.qualified),false);
    assert.equal(editableRule({...out,sourcePorts:[]},p2.qualified),false);assert.equal(editableRule({...out,protocol:'any'},p2.qualified),false);
    assert.equal(sameScope(scoped,base),false);assert.equal(sameRule(scoped,{...scoped,interface:'wf-test'}),false);
    const row={...ruleRow(1),direction:'out',interface:'wf-test',sourcePort:'20001',destinationPort:'20002',rule:out};
    const snap={...ruleSnapshot([row]),ruleCapabilities:p2.qualified};assert.equal(validRuleSnapshot(snap),true);
    assert.equal(validRuleSnapshot({...snap,rules:[{...row,direction:'in'}]}),false);assert.equal(validRuleSnapshot({...snap,rules:[{...row,interface:'eth0'}]}),false);
    assert.deepEqual(filterRules([row],'','','','','out','wf-test'),[row]);assert.deepEqual(filterRules([row],'','','','','in',''),[]);
  });
  await test('P2A exact preview bindings include selected and resulting links; pending protected outbound cannot confirm',()=>{
    const base=ruleRow(1).rule,selected={...base,direction:'in',interface:'eth0'},out={...base,direction:'out',interface:'wf-test',portStart:null,portEnd:null,sourcePorts:[[20001,20001]],destinationPorts:[[20002,20002]]};
    const p={operation:'update',selectedRule:selected,resultRule:out,protectedPorts:[22,5443],interfaceBindings:{eth0:2,'wf-test':7}};
    assert.equal(validLifecycle(p),true);assert.equal(previewBindingsMatch(p,p2.qualified,selected),true);
    assert.equal(previewBindingsMatch({...p,interfaceBindings:{eth0:9,'wf-test':7}},p2.qualified,selected),false);
    assert.equal(previewBindingsMatch({...p,selectedRule:{...selected,interface:'wf-test'},interfaceBindings:{'wf-test':7}},p2.qualified,selected),false);
    for(const b of [undefined,null,{}, {eth0:2}, {eth0:2,'wf-test':0},{eth0:2,'wf-test':7,extra:9}])assert.equal(validBindings({...p,interfaceBindings:b}),false);
    assert.equal(validLifecycle({...p,protectedPorts:[22,20001]}),false);assert.equal(validLifecycle({...p,protectedPorts:[22,20002]}),false);assert.equal(validLifecycle({...p,protectedPorts:[]}),false);
    assert.equal(validLifecycle({...p,protectedPorts:undefined}),false);assert.equal(validLifecycle({...p,resultRule:{...out,sourcePorts:[]}}),false);
  });
  const p2b=JSON.parse(await readFile('route-capability-fixture.json','utf8'));
  await test('P2B exact backend capabilities, routes, safe read-only opaque rows and family link eligibility',()=>{
    for(const k of ['qualified','only6','disabled','unqualified','one','mismatch'])assert.equal(validCapabilities(p2b[k]),true,k);
    assert.equal(validCapabilities({...p2b.qualified,routeSelectors:{...p2b.qualified.routeSelectors,requiresExplicitNetworks:false}}),false);
    for(const mutate of [c=>c.directionSelectors.routeAvailable=false,c=>c.directionSelectors.interfaceAvailable=false,c=>c.routeSelectors.families.reverse(),c=>c.routeSelectors.families[0].eligibleInterfaces[0].index=999,c=>c.routeSelectors.families[0].eligibleInterfaces.push(c.routeSelectors.families[0].eligibleInterfaces[0]),c=>c.routeSelectors.reloadPolicyDigest='invalid',c=>c.routeSelectors.liveReloadQualified=false]){
      const c=structuredClone(p2b.qualified);mutate(c);assert.equal(validCapabilities(c),false);
    }
    assert.equal(validRuleSnapshot(p2b.snapshot),true);
    assert.equal(editableRule(p2b.v4,p2b.qualified),true);assert.equal(editableRule(p2b.v6,p2b.only6),true);
    for(const cap of [p2b.only6,p2b.disabled,p2b.unqualified,p2b.one,p2b.mismatch,undefined])assert.equal(editableRule(p2b.v4,cap),false);
    const r=p2b.v4;
    for(const bad of [{...r,inputInterface:'lo'},{...r,inputInterface:'all'},{...r,outputInterface:r.inputInterface},{...r,interface:'eth0'},{...r,direction:'in'},{...r,protocol:'any'},{...r,sourcePorts:[]},{...r,destinationPorts:[]},{...r,source:'0.0.0.0/0'},{...r,destination:'198.18.40.0/24'},{...r,source:'198.18.041.2/32'},{...r,destination:'198.18.41.2;bad'}])assert.equal(validNormalizedRule(bad),false,JSON.stringify(bad));
    assert.equal(editableRule({...r,outputInterface:'eth0'},p2b.qualified),false);
    assert.equal(validNormalizedRule({...p2b.v6,source:'fd42:40:0:0:0:0:0:2/128'}),true);
    assert.equal(validNormalizedRule({...p2b.v6,source:'fd42:41::/64'}),false);
    assert.equal(validNormalizedRule({...p2b.v6,source:'::/0'}),false);
    for(const row of p2b.snapshot.rules.slice(2))assert.equal(rowActionAllowed(row,'update',true),false);
    const rows=p2b.snapshot.rules;
    assert.equal(filterRules(rows,'forward','','','','route','wf-alt').length,1);
    assert.equal(filterRules(rows,'','','','','route','wf-in').length,3);
    const unavailable={...p2b.snapshot,ruleCapabilities:p2b.unqualified,rules:rows.map(r=>({...r,manageable:false}))};
    assert.equal(validRuleSnapshot(unavailable),true);
    assert.equal(validRuleSnapshot({...p2b.snapshot,ruleCapabilities:p2b.unqualified}),false);
    assert.equal(validRuleSnapshot({...p2b.snapshot,rules:rows.map((r,i)=>i===0?{...r,outputInterface:'eth0'}:r)}),false);
  });
  await test('P2B exact ordered pairs, both ifindices and policy digest bind selected/result/intent; malformed pending cannot confirm',()=>{
    const r=p2b.v4,q=p2b.replacement;
    const review={operation:'update',selectedRule:r,resultRule:q,logicalPosition:1,protectedPorts:[22,5443],interfaceBindings:p2b.interfaceBindings,routeBindings:p2b.routeBindings,desiredTransition:{before:'active',after:'active'}};
    assert.equal(validLifecycle(review),true);assert.equal(previewBindingsMatch(review,p2b.qualified,r),true);
    assert.equal(validLifecycle({...review,resultRule:p2b.v6}),false);assert.equal(validLifecycle({...review,logicalPosition:null}),false);assert.equal(validLifecycle({...review,desiredTransition:{before:'absent',after:'active'}}),false);
    assert.equal(sameRule(r,{...r,inputInterface:r.outputInterface,outputInterface:r.inputInterface}),false);
    for(const bad of [{...review,routeBindings:undefined},{...review,routeBindings:review.routeBindings.slice(1)},{...review,routeBindings:[...review.routeBindings].reverse()},{...review,routeBindings:review.routeBindings.map(b=>({...b,forwarding:false}))},{...review,routeBindings:review.routeBindings.map(b=>({...b,reloadPolicyDigest:'x'}))},{...review,interfaceBindings:{'wf-in':7,'wf-out':11}},{...review,protectedPorts:[20001]},{...review,resultRule:{...q,sourcePorts:[]}}])assert.equal(validLifecycle(bad),false,JSON.stringify(bad));
    assert.equal(previewBindingsMatch({...review,interfaceBindings:{...review.interfaceBindings,'wf-alt':99}},p2b.qualified,r),false);
    assert.equal(previewBindingsMatch({...review,routeBindings:review.routeBindings.map(b=>({...b,reloadPolicyDigest:'a'.repeat(64)}))},p2b.qualified,r),false);
    assert.equal(previewBindingsMatch(review,p2b.unqualified,r),false);
    assert.equal(previewBindingsMatch(review,p2b.qualified,q),false);
    // Exact Python tuple order, including a link name that is a prefix of another.
    const a={...r,inputInterface:'eth0'},b={...r,inputInterface:'eth0.1'};
    const prefixed={...review,selectedRule:a,resultRule:b,interfaceBindings:{eth0:2,'eth0.1':3,'wf-out':11},routeBindings:[a,b].map(x=>({family:x.family,inputInterface:x.inputInterface,outputInterface:x.outputInterface,forwarding:true,reloadPolicyDigest:p2b.qualified.routeSelectors.reloadPolicyDigest}))};
    assert.equal(validLifecycle(prefixed),true);assert.equal(validLifecycle({...prefixed,routeBindings:[...prefixed.routeBindings].reverse()}),false);
  });
  const p2c=JSON.parse(await readFile('annotation-capability-fixture.json','utf8'));
  await test('P2C exact backend annotation inventory, qualification, canonical schema and byte-bounded NFC text',()=>{
    const cap=p2c.snapshot.ruleCapabilities;
    assert.equal(validCapabilities(cap),true);
    assert.equal(validRuleSnapshot(p2c.snapshot),true);
    assert.equal(validRuleSnapshot(p2c.unavailable),true);
    assert.equal(editableRule(p2c.annotated,cap),true);
    assert.equal(editableRule(p2c.annotated,p2c.unavailable.ruleCapabilities),false);
    assert.equal(editableRule(p2c.annotated,undefined),false);
    for(const patch of [{logModes:['log','none','log-all']},{commentMaxUtf8Bytes:97},{rateLimitPerMinute:4},{rateLimitBurst:9},{commentMetadataOnly:false},{directions:['in','out','route']},{protocols:['tcp','udp','any']}])assert.equal(validCapabilities({...cap,annotationSelectors:{...cap.annotationSelectors,...patch}}),false);
    for(const v of ['Rule 42 - سلام','a .,_-:()','é'.repeat(48),null])assert.equal(validComment(v),true);
    for(const v of ['', 'a!','a#b','a\nb','a\u200cb','x'.repeat(97),' a','a ','a"b',"a'b",'a;b','a\\b','delete','LOG-ALL','e\u0301','é'.repeat(49),'😀'])assert.equal(validComment(v),false,v);
    for(const r of [{...p2c.base,logMode:'log'},{...p2c.base,comment:'hello'},{...p2c.annotated,logMode:'bad'},{...p2c.annotated,protocol:'any'},{...p2c.annotated,portStart:null,portEnd:null},{...p2b.v4,logMode:'log',comment:null}])assert.equal(validNormalizedRule(r),false,JSON.stringify(r));
    assert.equal(validNormalizedRule(p2c.outbound),true);
    assert.equal(hasAnnotations(p2c.base),false);
    assert.equal(sameAnnotations({...p2c.base,logMode:'none',comment:null},p2c.base),true);
    assert.equal(sameRule(p2c.annotated,p2c.replacement),false);
    assert.equal(filterRules(p2c.snapshot.rules,'سلام','','','').length,1);
    assert.match(ruleDescription(p2c.annotated),/Logging: log · Comment: Rule 42/);
  });
  await test('P2C preview and journal preserve exact old/new annotations and clearing transition',()=>{
    const p=p2c.preview,review={...p,resultRule:p.after};
    assert.equal(validLifecycle(review),true);
    assert.equal(validLifecycle(p2c.pending),true);
    for(const operation of [undefined,'unknown','enable','disable']) {
      assert.equal(validLifecycle({...p2c.pending,operation}),false);
      assert.equal(validLifecycle({...p2c.pending,operation,selectedRule:null}),false);
      assert.equal(validLifecycle({...p2c.pending,operation,resultRule:p2c.base}),false);
    }
    assert.equal(validLifecycle({operation:'enable',selectedRule:null,resultRule:null,routeBindings:[]}),true);
    assert.equal(validLifecycle({routeBindings:[]}),true);
    assert.equal(sameRouteNetworks({...p2c.annotated,source:'198.18.1.42/24'},{...p2c.annotated,source:'198.18.1.0/24'}),true);
    assert.equal(sameRouteNetworks({...p2c.annotated,destination:'198.18.3.0/24'},{...p2c.annotated,destination:'198.18.4.0/24'}),false);
    assert.equal(previewBindingsMatch(review,p2c.snapshot.ruleCapabilities,p2c.annotated),true);
    assert.equal(previewBindingsMatch({...review,selectedRule:p2c.base},p2c.snapshot.ruleCapabilities,p2c.annotated),false);
    assert.equal(validLifecycle({...review,resultRule:{...p2c.replacement,comment:undefined}}),false);
    assert.equal(validLifecycle({...review,desiredTransition:undefined}),false);
    assert.equal(validLifecycle({...review,selectedRule:p2c.replacement}),false);
    assert.equal(validLifecycle({...review,protectedPorts:[18080]}),false);
    assert.equal(validLifecycle({...review,protectedPorts:undefined}),false);
    assert.equal(validLifecycle({...p2c.clearing,resultRule:p2c.clearing.after}),true);
    assert.deepEqual(p2c.clearing.after,p2c.base);
    const enable={operation:'rule-enable',protectedPorts:[22,5443],selectedRule:p2c.annotated,resultRule:p2c.annotated,logicalPosition:2,desiredTransition:{before:'disabled',after:'active'},interfaceBindings:{},routeBindings:[]};
    assert.equal(validLifecycle(enable),true);
    assert.equal(validLifecycle({...enable,resultRule:p2c.base}),false);
  });
  await test('structured rules require unique exact server identity and valid normalized schema',()=>{
    const r=ruleRow(1,{family:6,source:'2001:db8::/64'}), good=ruleSnapshot([r],1,false);
    assert.equal(validRuleSnapshot(good),true);assert.equal(validNormalizedRule({...r.rule,portStart:0}),false);
    assert.equal(validRuleSnapshot({...good,snapshot:'invalid'}),false);assert.equal(validRuleSnapshot({...good,rules:[r,r]}),false);
    assert.equal(validRuleSnapshot({...good,rules:[{...r,family:'ipv4'}]}),false);assert.equal(validRuleSnapshot({...good,rules:[{...r,rule:null}]}),false);
  });
  await test('row authorization and filtering preserve authoritative state and family',()=>{
    const r=ruleRow(1,{family:6,source:'2001:db8::/64'}), p=ruleRow(2,{protectedRule:true});
    assert.equal(rowActionAllowed(r,'update',false),true);assert.equal(rowActionAllowed(p,'delete',true),false);
    assert.equal(rowActionAllowed(r,'rule-disable',false),false);assert.equal(rowActionAllowed({...r,enabled:false},'rule-enable',true),true);
    assert.deepEqual(filterRules([r,p],'2001:db8','ipv6','',''),[r]);assert.deepEqual(filterRules([r,p],'','','','protected'),[p]);
  });
  await test('saved disabled rule identity and logical order are distinct from active kernel numbering',()=>{
    const a={...ruleRow(1),logicalPosition:1},b={...ruleRow(2),logicalPosition:2,position:null,enabled:false},c={...ruleRow(3),logicalPosition:3,position:2};
    const snap=ruleSnapshot([a,b,c],1,true);assert.equal(validRuleSnapshot(snap),true);assert.equal(ruleNumber(b),2);assert.equal(rowActionAllowed(b,'rule-discard',true),true);
    assert.equal(rowActionAllowed(b,'update',true),false);assert.equal(rowActionAllowed(b,'delete',true),false);assert.equal(rowActionAllowed(b,'rule-discard',false),false);
    assert.equal(validRuleSnapshot({...snap,toggleSupported:false}),false);assert.equal(validRuleSnapshot({...snap,rules:[a,{...b,position:2},c]}),false);assert.equal(validRuleSnapshot({...snap,rules:[a,{...b,logicalPosition:1},c]}),false);
    assert.equal(validLifecycle({operation:'rule-discard',selectedRule:b.rule,resultRule:null,logicalPosition:2,desiredTransition:{before:'disabled',after:'absent'}}),true);
    assert.equal(validLifecycle({operation:'rule-discard',selectedRule:b.rule,resultRule:b.rule,logicalPosition:2,desiredTransition:{before:'disabled',after:'absent'}}),false);
    assert.equal(validLifecycle({operation:'rule-enable',selectedRule:b.rule,resultRule:{...b.rule,portStart:9},logicalPosition:2,desiredTransition:{before:'disabled',after:'active'}}),false);
  });
  await test('raw textual delta ignores sequence renumbering but preserves multiplicity',()=>{
    assert.deepEqual(snapshotChanges(['[ 1] a','[ 2] b','[ 3] b'],['[ 1] b']),{removed:['[ 1] a','[ 3] b'],added:[]});
  });
  const { HostOverviewComponent } = await import(pathToFileURL(resolve(cache,'host-overview.component.mjs')).href);
  await test('overview uses bounded sampling, cancels and clears on expiry',()=>{
    let requests=0, cancelled=0, listener;
    globalThis.document={hidden:false, addEventListener:(name,fn)=>listener=fn, removeEventListener:()=>listener=undefined};
    const overview=new HostOverviewComponent({get:()=>new Observable(subscriber=>{requests++;return ()=>cancelled++;})});
    overview.ngOnInit(); overview.refresh(); assert.equal(requests,1);
    document.hidden=true; listener(); assert.equal(cancelled,1);
    document.hidden=false; listener(); assert.equal(requests,2);
    overview.ngOnDestroy();assert.equal(cancelled,2);assert.equal(listener,undefined);
    assert.equal(overview.bytes(null),'Unavailable');assert.equal(overview.bytes(0),'0 B');assert.match(overview.bytes(1024),/1 KiB/);
    assert.equal(overview.limit('unlimited',null,' cores'),'No explicit limit');
    assert.equal(overview.duration(90060),'1d 1h 1m');
    const expired=new HostOverviewComponent({get:()=>throwError(()=>new HttpErrorResponse({status:401}))});
    expired.refresh();assert.match(expired.error(),/Session expired/);assert.equal(expired.snapshot(),null);
    delete globalThis.document;
  });
  const {unitView,runtimeGroup,stateOptions,defaultUnitSort,stateLabel,displayState}=await import(pathToFileURL(resolve(cache,'service-unit-view.mjs')).href);
  const serviceUnits=[
    {unit:'zeta.service',active:'inactive',sub:'dead',boot:'disabled',load:'loaded',actions:[]},
    {unit:'Alpha.service',active:'active',sub:'running',boot:'enabled',load:'loaded',actions:['stop']},
    {unit:'beta.service',active:'failed',sub:'failed',boot:'masked',load:'error',actions:[]},
    {unit:'missing.service',active:'',sub:'',boot:'',load:'not-found',actions:[]},
    {unit:'gamma.service',active:'activating',sub:'start',boot:'static',load:'loaded',actions:[]},
    {unit:'delta.service',active:'future-state',sub:'other',boot:'',load:'',actions:[]}
  ];
  const names=a=>a.map(u=>u.unit);
  await test('service name sorting is deterministic and original records/actions untouched',()=>{
    const before=JSON.stringify(serviceUnits);
    assert.deepEqual(names(unitView(serviceUnits,'','','','',defaultUnitSort)),['Alpha.service','beta.service','delta.service','gamma.service','missing.service','zeta.service']);
    assert.deepEqual(names(unitView(serviceUnits,'','','','',{key:'unit',direction:'descending'})),['zeta.service','missing.service','gamma.service','delta.service','beta.service','Alpha.service']);
    assert.equal(JSON.stringify(serviceUnits),before);
  });
  await test('service search trims and ignores case, combines exact state filters',()=>{
    assert.deepEqual(names(unitView(serviceUnits,'  ALPHA ','active','loaded','enabled',defaultUnitSort)),['Alpha.service']);
    assert.deepEqual(unitView(serviceUnits,'alpha','inactive','','',defaultUnitSort),[]);
    assert.deepEqual(unitView(serviceUnits,'','active','error','',defaultUnitSort),[]);
  });
  await test('runtime groups never treat absent/unknown/transitioning as inactive',()=>{
    assert.equal(runtimeGroup(null),'unknown');assert.equal(runtimeGroup(''),'unknown');assert.equal(runtimeGroup('future-state'),'unknown');
    for(const state of ['activating','deactivating','reloading','refreshing'])assert.equal(runtimeGroup(state),'transitioning');
    assert.deepEqual(names(unitView(serviceUnits,'','inactive','','',defaultUnitSort)),['zeta.service']);
    assert.deepEqual(names(unitView(serviceUnits,'','unknown','','',defaultUnitSort)),['delta.service','missing.service']);
    assert.deepEqual(names(unitView(serviceUnits,'','transitioning','','',defaultUnitSort)),['gamma.service']);
  });
  await test('runtime sorting uses meaningful group order, stable unit-name ties and reversal',()=>{
    assert.deepEqual(names(unitView(serviceUnits,'','','','',{key:'active',direction:'ascending'})),['Alpha.service','zeta.service','beta.service','gamma.service','delta.service','missing.service']);
    assert.deepEqual(names(unitView(serviceUnits,'','','','',{key:'active',direction:'descending'})).slice(0,2),['missing.service','delta.service']);
  });
  await test('boot/load exact states include unknown and retained unavailable filter selection',()=>{
    assert.deepEqual(stateOptions(serviceUnits,'boot','enabled'),['disabled','enabled','masked','static','unknown']);
    assert.deepEqual(stateOptions([], 'load','not-found'),['not-found']);
    assert.deepEqual(names(unitView(serviceUnits,'','','unknown','unknown',defaultUnitSort)),['delta.service']);
    assert.equal(stateLabel(undefined),'unknown');assert.equal(displayState('Future-State'),'Future-State');assert.equal(displayState(undefined),'unknown');
    assert.deepEqual(names(unitView(serviceUnits,'','','','',{key:'load',direction:'ascending'})),['beta.service','Alpha.service','gamma.service','zeta.service','missing.service','delta.service']);
    assert.deepEqual(names(unitView(serviceUnits,'','','','',{key:'boot',direction:'descending'})),['delta.service','missing.service','gamma.service','beta.service','Alpha.service','zeta.service']);
  });
  const {validPackagePlan,validPackageJob,validUpdatePage,packageBytes}=await import(pathToFileURL(resolve(cache,'package-transactions.component.mjs')).href);
  const request={operation:'upgrade',selection:'selected',packages:['nginx']},change={name:'nginx',action:'upgrade',installedVersion:'1',candidateVersion:'2',origin:'Ubuntu',requested:true};
  const validPlan={operation:'upgrade',canConfirm:true,planId:'fixture',expiresAtUtc:'2026-12-27T23:59:59Z',requested:['nginx'],changes:[change],blocked:[],downloadBytes:1024,additionalDiskBytes:null,restartRisk:'Services may restart',warning:'Review'};
  await test('package plan requires exact operation, review data, changes and expiry',()=>{assert.equal(validPackagePlan(validPlan,request),true);for(const patch of [{operation:'install'},{canConfirm:'true'},{planId:null},{expiresAtUtc:'bad'},{changes:[]},{restartRisk:''},{changes:[{...change,action:'remove'}]},{changes:Array(201).fill(change)},{requested:['other']},{blocked:[{name:'held',reason:'held'}]}])assert.equal(validPackagePlan({...validPlan,...patch},request),false);});
  await test('blocked package preview has no confirm eligibility, unknown size stays unknown',()=>{assert.equal(validPackagePlan({...validPlan,canConfirm:false,planId:null,expiresAtUtc:null,changes:[],blocked:[{name:'nginx',reason:'Protected'}]},request),true);assert.equal(validPackagePlan({...validPlan,blocked:[{name:'held',reason:'held'}],additionalDiskBytes:-1048576},{operation:'upgrade',selection:'all',packages:[]}),true);assert.equal(validPackagePlan({...validPlan,downloadBytes:-1},request),false);assert.equal(packageBytes(null),'Unknown');assert.match(packageBytes(1024),/1024 B/);});
  await test('package job status requires known state and actor-visible job ID',()=>{assert.equal(validPackageJob({jobId:null,state:'none',changes:[]}),true);assert.equal(validPackageJob({jobId:'id',state:'running',changes:[change]}),true);assert.equal(validPackageJob({jobId:null,state:'succeeded',changes:[]}),false);assert.equal(validPackageJob({jobId:'id',state:'invented',changes:[]}),false);assert.equal(validPackageJob({jobId:'id',state:'failed',changes:[{...change,observedVersion:'2.0',verification:'matched'},{...change,observedVersion:null,verification:'unverified'}]}),true);assert.equal(validPackageJob({jobId:'id',state:'failed',changes:[{...change,verification:'invented'}]}),false);});
  await test('installed update page distinguishes valid empty metadata from malformed response',()=>{const p={items:[],total:0,nextOffset:null,readOnly:true,observedAtUtc:'2026-12-27T00:00:00Z'};assert.equal(validUpdatePage(p),true);assert.equal(validUpdatePage({...p,total:-1}),false);assert.equal(validUpdatePage({...p,readOnly:'false'}),false);assert.equal(validUpdatePage({...p,nextOffset:10001}),false);});
  const {ServiceReads,isAgentReadContention}=await import(pathToFileURL(resolve(cache,'service-reads.mjs')).href);
  const busyRead=new HttpErrorResponse({status:409,error:{error:'Another firewall request is in progress.'}});
  await test('service read contention classifier accepts only exact known 409',()=>{assert.equal(isAgentReadContention(busyRead),true);assert.equal(isAgentReadContention(new HttpErrorResponse({status:409,error:{error:'Plan changed'}})),false);assert.equal(isAgentReadContention(new HttpErrorResponse({status:503,error:busyRead.error})),false);});
  await test('service reads serialize and retry only bounded known contention',async()=>{
    const queue=new ServiceReads();const order=[];let attempts=0;
    const first=firstValueFrom(queue.read(()=>{order.push('a');attempts++;return attempts<3?throwError(()=>busyRead):of('done');}));
    const second=firstValueFrom(queue.read(()=>{order.push('b');return of('next');}));
    assert.equal(queue.reading(),true);assert.deepEqual(await Promise.all([first,second]),['done','next']);assert.deepEqual(order,['a','a','a','b']);assert.equal(queue.reading(),false);
    let bad=0;await assert.rejects(firstValueFrom(queue.read(()=>{bad++;return throwError(()=>new HttpErrorResponse({status:409,error:{error:'invalid'}}));})));assert.equal(bad,1);
    let exhausted=0;await assert.rejects(firstValueFrom(queue.read(()=>{exhausted++;return throwError(()=>busyRead);})));assert.equal(exhausted,3);assert.equal(queue.reading(),false);
  });
  await test('service read queued and retry cancellation does not leak or replay',async()=>{
    const queue=new ServiceReads();let attempts=0,second=0;
    const a=queue.read(()=>{attempts++;return throwError(()=>busyRead);}).subscribe({error:()=>{}});
    const b=queue.read(()=>{second++;return of(null);}).subscribe();
    await new Promise(r=>setTimeout(r,25));a.unsubscribe();b.unsubscribe();await new Promise(r=>setTimeout(r,350));assert.equal(attempts,1);assert.equal(second,0);assert.equal(queue.reading(),false);
    assert.equal(await firstValueFrom(queue.read(()=>of('fresh'))),'fresh');assert.equal(queue.reading(),false);
  });
  const {journalTime,parseJournal,filterJournal,isJournalUnit}=await import(pathToFileURL(resolve(cache,'service-journal-view.mjs')).href);
  await test('journal microsecond UTC instant and explicit offset are readable; malformed time unavailable',()=>{const t=journalTime('1798380000123456');assert.equal(t.dateTime,new Date(1798380000123).toISOString());assert.notEqual(t.displayTime,'1798380000123456');assert.equal(journalTime('2026-12-27T14:00:00Z').dateTime,'2026-12-27T14:00:00.000Z');assert.deepEqual(journalTime('bad'),{displayTime:'Time unavailable',dateTime:null});assert.equal(journalTime('99999999999999999999').dateTime,null);});
  await test('journal bound, malformed state, exact selected units and local filter',()=>{assert.equal(isJournalUnit('ssh.service'),true);assert.equal(isJournalUnit('ssh.socket'),false);assert.equal(isJournalUnit('nginx.service;id'),false);assert.deepEqual(parseJournal({entries:[]}),[]);assert.equal(parseJournal({entries:Array(51).fill({timestamp:'1',message:'a'})}),null);assert.equal(parseJournal({entries:[{timestamp:123,message:'x'}]}),null);const entries=parseJournal({entries:[{timestamp:'1',message:'Started Nginx'},{timestamp:'bad',message:'Stopped'}]});assert.equal(filterJournal(entries,' NGINX ').length,1);assert.equal(entries.length,2);});
  const csrfReply=(app,token)=>({token,instance:app.session()?.instance??null});
  function fixture(status) {
    const http = {
      get: () => of(csrfReply(app,'test-only-token')),
      post: () => status !== null ? throwError(() => new HttpErrorResponse({ status })) : of(null)
    };
    const app = new AppComponent(http,new SessionLifecycle());
    app.lifecycle.accept(fixtureSession(),performance.now());
    app.inventory.set({ users: [], groups: [] });
    app.firewall.set({ available: true, status: 'inactive', rules: [], error: null });
    app.events.set([{ when: 'test', event: 'test', actor: 'fixture' }]);
    app.currentView.set('activity');
    return app;
  }
  for (const status of [0, 400, 500]) {
    await test(`failed logout (${status}) preserves session and reports failure`, async () => {
      const app = fixture(status); await app.logout();
      assert.equal(app.session()?.userName, 'fixture');
      assert.match(app.error(), /could not be confirmed/);
    });
  }
  await test('successful logout clears all sensitive view state', async () => {
    const app=fixture(null); await app.logout();
    assert.equal(app.session(),null); assert.equal(app.inventory(),null);
    assert.equal(app.firewall(),null); assert.deepEqual(app.events(),[]);
    assert.equal(app.currentView(),'overview');
  });
  await test('expired logout clears local session', async () => {
    const app=fixture(401); await app.logout(); assert.equal(app.session(),null);
  });
  await test('401 refresh clears stale host data and activity', async () => {
    const app=fixture(null);
    app.http.get=()=>throwError(()=>new HttpErrorResponse({status:401}));
    await app.refresh();
    assert.equal(app.session(),null); assert.equal(app.inventory(),null);
    assert.equal(app.firewall(),null); assert.deepEqual(app.events(),[]);
    assert.match(app.error(),/expired/);
  });
  await test('login obtains a fresh token after session expiration', async () => {
    const app=fixture(null); app.session.set(null); app.csrf='';
    let posted=false;
    app.http.get=(path)=>of(path.endsWith('csrf') ? csrfReply(app,'fresh-test-token') : path.endsWith('audit') ? [] : {});
    app.http.post=()=>{ posted=true; return of(fixtureSession()); };
    await app.login(); assert.equal(posted,true); assert.equal(app.session()?.userName,'fixture');
  });
  await test('viewer refresh never requests audit and clears stale events', async () => {
    const app=fixture(null); app.lifecycle.accept(fixtureSession('fixture','viewer'),performance.now());
    const calls=[]; app.http.get=(path)=>{calls.push(path); return of({});};
    await app.refresh(); assert.equal(calls.includes('/api/audit'),false);
    assert.deepEqual(app.events(),[]); assert.equal(app.busy(),false);
  });
  await test('refresh without session makes no request', async () => {
    const app=fixture(null); app.session.set(null);
    app.http.get=()=>{throw new Error('unexpected request');};
    await app.refresh(); assert.equal(app.busy(),false);
  });
  await test('refresh failure reports error and clears busy', async () => {
    const app=fixture(null); app.http.get=()=>throwError(()=>new HttpErrorResponse({status:500}));
    await app.refresh(); assert.match(app.error(),/could not be loaded/); assert.equal(app.busy(),false);
  });
  for (const status of [401,429]) {
    await test('login failure '+status+' clears password and busy', async () => {
      const app=fixture(status); app.session.set(null); app.loginPassword.set('test-only');
      await app.login(); assert.equal(app.loginPassword(),''); assert.equal(app.busy(),false);
      assert.match(app.error(),status===429?/Too many/:/not accepted/);
    });
  }
  await test('startup without authenticated session completes loading', async () => {
    const app=fixture(null); app.session.set(null); app.http.get=(path)=>path.endsWith('csrf')?of(csrfReply(app,'test')):throwError(()=>new HttpErrorResponse({status:401}));
    await app.ngOnInit(); assert.equal(app.session(),null); assert.equal(app.loading(),false);
  });
  await test('navigation updates selected view', async () => {
    const app=fixture(null); app.go('firewall'); app.ngAfterViewChecked(); assert.equal(app.currentView(),'firewall');
  });
  await test('navigation resets the authenticated content scroll position', async () => {
    const app=fixture(null); const positions=[];
    app.mainContent={nativeElement:{scrollTo:value=>positions.push(value)}};
    app.ngAfterViewChecked(); assert.deepEqual(positions,[]);
    app.go('users'); assert.equal(app.currentView(),'users'); assert.deepEqual(positions,[]);
    app.ngAfterViewChecked(); app.ngAfterViewChecked();
    assert.deepEqual(positions,[{top:0,left:0,behavior:'instant'}]);
  });
  await test('startup restores admin session and loads all host data', async () => {
    const app = fixture(null); const calls=[];
    const firewall={available:true,status:'active',rules:['443/tcp (v6)'],error:null};
    const inventory={users:[{userName:'fixture'}],groups:[]}; const events=[{when:'now',event:'login',actor:'fixture'}];
    app.http.get=(path,opts)=>{calls.push([path,opts]);return of(({ '/api/auth/csrf':csrfReply(app,'fresh'), '/api/auth/me':fixtureSession(), '/api/host/firewall':firewall, '/api/host/users':inventory, '/api/audit':events })[path]);};
    await app.ngOnInit(); assert.equal(app.loading(),false); assert.deepEqual(app.firewall(),firewall); assert.deepEqual(app.inventory(),inventory); assert.deepEqual(app.events(),events);
    assert.equal(calls[0][1].withCredentials,true); assert.equal(calls[1][1].withCredentials,true);
  });
  await test('busy login does not send duplicate requests', async () => {
    const app=fixture(null); app.busy.set(true); let calls=0;
    app.http.post=()=>{calls++;return of(null);}; await app.login(); assert.equal(calls,0);
  });
  await test('missing CSRF blocks login when token endpoint fails', async () => {
    const app=fixture(null); app.csrf=''; app.session.set(null); let calls=0;
    app.http.get=()=>throwError(()=>new Error('offline')); app.http.post=()=>{calls++;return of(null);};
    await app.login(); assert.equal(calls,0); assert.equal(app.busy(),false); assert.match(app.error(),/trusted HTTPS/);
  });
  await test('login sends credentials and refreshes identity-bound CSRF', async () => {
    const app=fixture(null); app.session.set(null); app.loginName.set('fixture'); app.loginPassword.set('secret-test'); app.csrf='old';
    let sent; app.http.post=(...args)=>{sent=args;return of(fixtureSession('fixture','viewer'));};
    app.http.get=(path)=>of(path.endsWith('csrf')?csrfReply(app,'new'):{});
    await app.login(); assert.equal(sent[0],'/api/auth/login'); assert.deepEqual(sent[1],{userName:'fixture',password:'secret-test'});
    assert.equal(sent[2].headers['X-WallForge-CSRF'],'old'); assert.equal(sent[2].withCredentials,true); assert.equal(app.csrf,'new'); assert.equal(app.loginPassword(),'');
  });
  await test('non HTTP login error reports rejection', async () => {
    const app=fixture(null); app.session.set(null); app.csrf='token'; app.http.post=()=>throwError(()=>new Error('offline'));
    await app.login(); assert.match(app.error(),/not accepted/); assert.equal(app.busy(),false);
  });
  await test('non HTTP logout failure retains session', async () => {
    const app=fixture(null); app.http.post=()=>throwError(()=>new Error('offline'));
    await app.logout(); assert.equal(app.session()?.userName,'fixture'); assert.match(app.error(),/could not be confirmed/);
  });
  await test('audit authorization revocation clears sensitive state', async () => {
    const app=fixture(null); app.http.get=(path)=>path.endsWith('audit')?throwError(()=>new HttpErrorResponse({status:401})):of({});
    await app.refresh(); assert.equal(app.session(),null); assert.equal(app.inventory(),null); assert.equal(app.firewall(),null); assert.deepEqual(app.events(),[]);
  });
  await test('logout sends current CSRF and obtains replacement', async () => {
    const app=fixture(null); app.csrf='old'; let sent; app.http.post=(...args)=>{sent=args;return of(null);};
    app.http.get=()=>of(csrfReply(app,'new')); await app.logout();
    assert.equal(sent[0],'/api/auth/logout'); assert.equal(sent[2].headers['X-WallForge-CSRF'],'old'); assert.equal(sent[2].withCredentials,true); assert.equal(app.csrf,'new');
  });
  await test('refresh handles non HTTP transport failure', async () => {
    const app=fixture(null); app.http.get=()=>throwError(()=>new Error('offline'));
    await app.refresh(); assert.match(app.error(),/could not be loaded/); assert.equal(app.busy(),false);
  });
  await test('session revoked during pending inventory refresh never requests audit', async () => {
    const app=fixture(null); const calls=[];
    app.http.get=(path)=>{calls.push(path); if(path.endsWith('users')) app.lifecycle.end(); return of({});};
    await app.refresh(); assert.equal(calls.includes('/api/audit'),false); assert.deepEqual(app.events(),[]);
  });
  await test('startup with unavailable CSRF and session endpoints reports connection failure', async () => {
    const app=fixture(null); app.session.set(null); app.http.get=()=>throwError(()=>new Error('offline'));
    await app.ngOnInit(); assert.equal(app.loading(),false); assert.equal(app.session(),null); assert.match(app.error(),/trusted HTTPS/);
  });
  await test('logout token refresh failure does not restore cleared session', async () => {
    const app=fixture(null); app.csrf='bound'; app.http.get=()=>throwError(()=>new Error('offline'));
    await app.logout(); assert.equal(app.session(),null); assert.equal(app.inventory(),null); assert.match(app.error(),/trusted HTTPS/);
  });
  await test('local idle deadline locks and authoritative rejection ends session',async()=>{
    const lifecycle=new SessionLifecycle(); const user=fixtureSession('fixture','admin','native',50);
    assert.equal(lifecycle.accept(user,performance.now()),true);
    lifecycle.start(async()=>{if(Date.now()>=Date.parse(user.expiresAtUtc))throw new HttpErrorResponse({status:401});return refreshFixtureClock(user);}); await lifecycle.verify();
    assert.equal(lifecycle.session()?.expiresAtUtc,user.expiresAtUtc);
    await new Promise(r=>setTimeout(r,60)); assert.equal(lifecycle.expireIfDue(),true); await new Promise(r=>setTimeout(r,0)); assert.equal(lifecycle.session(),null);
    lifecycle.stop();
  });
  await test('warning opens native top layer, ignores duplicate and missing dialog, then closes',()=>{
    const app=fixture(null);let opened=0,closed=0;
    app.lifecycle.changes.next('warning');app.dismissWarning();
    const dialog={open:false,showModal(){this.open=true;opened++;},close(){this.open=false;closed++;}};
    app.sessionWarning={nativeElement:dialog};
    app.lifecycle.changes.next('warning');
    app.lifecycle.changes.next('warning');
    assert.equal(opened,1);assert.equal(dialog.open,true);
    app.lifecycle.changes.next('warning-cleared');
    assert.equal(closed,1);assert.equal(dialog.open,false);
    app.sessionWarning=undefined;app.lifecycle.changes.next('warning-cleared');app.ngOnDestroy();
  });
  await test('registered explicit renewal is a CSRF POST, keeps verified view and original instance',async()=>{
    const app=fixture(null);const user=fixtureSession();let sent;
    app.http.get=path=>of(path.endsWith('csrf')?csrfReply(app,'bound'):path.endsWith('/me')?user:path.endsWith('audit')?[]:{});
    app.http.post=(...args)=>{sent=args;return of(renewFixtureSession(user));};
    await app.ngOnInit();app.go('firewall');
    await app.lifecycle.renew();
    assert.equal(sent[0],'/api/auth/renew');assert.deepEqual(sent[1],{instance:user.instance});assert.equal(sent[2].headers['X-WallForge-CSRF'],'bound');
    assert.equal(sent[2].withCredentials,true);assert.equal(app.currentView(),'firewall');
    assert.equal(app.lifecycle.verified(),true);assert.equal(app.session().instance,user.instance);
    app.ngOnDestroy();
  });
  await test('late GET started before renewal cannot erase populated same-lease draft',async()=>{
    const app=fixture(null);const original=fixtureSession('fixture','admin','native',180000);
    app.lifecycle.accept(original,performance.now());app.go('firewall');
    app.inventory.set({users:[],groups:[]});
    let resolveRead;const late=new Promise(r=>resolveRead=r);
    app.lifecycle.start(()=>late,async()=>renewFixtureSession(original));
    const checking=app.lifecycle.verify();
    await app.lifecycle.renew();const extended=app.session();
    assert.ok(Date.parse(extended.expiresAtUtc)>Date.parse(original.expiresAtUtc));
    resolveRead({...original,serverTimeUtc:new Date().toISOString()});await checking;
    assert.equal(app.lifecycle.verified(),true);assert.equal(app.currentView(),'firewall');
    assert.deepEqual(app.inventory(),{users:[],groups:[]});assert.equal(app.session().expiresAtUtc,extended.expiresAtUtc);
    app.ngOnDestroy();
  });
  await test('fresh login discards anonymous CSRF, locks on bad authenticated token, then reacquires for renew/logout',async()=>{
    const app=fixture(null);app.session.set(null);const user=fixtureSession();
    let signed=false,badToken=true,hostReads=0;const posts=[];
    app.http.get=path=>{
      if(path.endsWith('csrf'))return of(csrfReply(app,signed?(badToken?'   ':'bound'):'anonymous'));
      if(path.endsWith('/me'))return signed?of(refreshFixtureClock(user)):throwError(()=>new HttpErrorResponse({status:401}));
      hostReads++;return of(path.endsWith('audit')?[]:{});
    };
    app.http.post=(path,body,options)=>{
      posts.push([path,options.headers['X-WallForge-CSRF']]);
      if(path.endsWith('/login')){signed=true;return of(user);}
      if(path.endsWith('/renew'))return of(renewFixtureSession(user));
      signed=false;return of(null);
    };
    await app.ngOnInit();await app.login();
    assert.equal(app.csrf,'');assert.equal(app.lifecycle.verified(),false);assert.equal(hostReads,0);
    assert.deepEqual(posts,[['/api/auth/login','anonymous']]);
    badToken=false;await app.lifecycle.verify();await new Promise(r=>setTimeout(r,0));
    assert.equal(app.csrf,'bound');assert.equal(app.lifecycle.verified(),true);assert.ok(hostReads>0);
    app.csrf='';await app.lifecycle.renew();
    assert.deepEqual(posts.at(-1),['/api/auth/renew','bound']);
    app.csrf='';await app.logout();
    assert.deepEqual(posts.at(-1),['/api/auth/logout','bound']);
    assert.equal(app.session(),null);assert.equal(posts.length,3);app.ngOnDestroy();
  });
  await test('malformed token, failed refresh or late old-identity token cannot authorize explicit requests',async()=>{
    const app=fixture(null);app.csrf='';
    app.http.get=()=>of({token:42});await app.ensureCsrf();assert.equal(app.csrf,'');
    app.http.get=()=>of(null);await app.ensureCsrf();assert.equal(app.csrf,'');
    let posts=0;app.http.get=()=>throwError(()=>new Error('offline'));app.http.post=()=>{posts++;return of(null)};
    app.lifecycle.start(()=>Promise.resolve(fixtureSession()),()=>app.renewSession());
    await app.lifecycle.renew();assert.equal(posts,0);assert.equal(app.lifecycle.verified(),false);
    await app.logout();assert.equal(posts,0);assert.equal(app.csrf,'');
    let emit;app.http.get=()=>new Observable(observer=>emit=observer);
    const pending=app.ensureCsrf();app.lifecycle.end();emit.next({token:'old-lease'});emit.complete();await pending;
    assert.equal(app.csrf,'');app.ngOnDestroy();
  });
  await test('startup verified cookie without token obtains authenticated token or stays locked',async()=>{
    const app=fixture(null);app.session.set(null);const user=fixtureSession();let csrfCalls=0,hostReads=0;
    app.http.get=path=>{
      if(path.endsWith('csrf')){csrfCalls++;return csrfCalls===1?throwError(()=>new Error('offline')):of(csrfReply(app,'bound'));}
      if(path.endsWith('/me'))return of(user);
      hostReads++;return of(path.endsWith('audit')?[]:{});
    };
    await app.ngOnInit();assert.equal(csrfCalls,1);assert.equal(app.lifecycle.verified(),false);
    await app.lifecycle.verify();await new Promise(r=>setTimeout(r,0));assert.equal(csrfCalls,2);assert.equal(app.csrf,'bound');assert.ok(hostReads>0);app.ngOnDestroy();
  });
  await test('invisible other-cookie lease replacement cannot supply old tab CSRF or trigger renew/logout',async()=>{
    const app=fixture(null);app.csrf='';const replacement=fixtureSession('replacement');let posts=0;
    app.http.get=()=>of({token:'replacement-bound',instance:replacement.instance});
    app.http.post=()=>{posts++;return of(null);};
    app.lifecycle.start(async()=>replacement,()=>app.renewSession());
    await app.lifecycle.renew();
    assert.equal(posts,0);assert.equal(app.csrf,'');assert.equal(app.lifecycle.verified(),false);
    await app.logout();assert.equal(posts,0);assert.equal(app.session().userName,'fixture');
    await app.lifecycle.verify();assert.equal(app.session(),null);app.ngOnDestroy();
  });
  await test('old lease token fetch cannot trigger renewal, logout or restore under new identity',async()=>{
    for(const action of ['renewSession','logout','restoreAccess']){
      const app=fixture(null);app.csrf='';let complete,posts=0,hostReads=0;
      app.http.get=path=>path.endsWith('csrf')?new Observable(observer=>complete=observer):(++hostReads,of({}));
      app.http.post=()=>{posts++;return of(null);};
      const pending=app[action]().catch(()=>{});
      app.lifecycle.accept(fixtureSession('replacement'),performance.now());app.csrf='new-bound';
      complete.next({token:'old-bound'});complete.complete();await pending;
      assert.equal(app.session().userName,'replacement');assert.equal(app.csrf,'new-bound');
      assert.equal(posts,0);assert.equal(hostReads,0);app.ngOnDestroy();
    }
  });
  await test('late successful or failed logout never clears a newer lease; an already ended 401 stays ended',async()=>{
    for(const failure of [false,true]){
      const app=fixture(null);app.csrf='old';let pendingPost;
      app.http.post=()=>new Observable(observer=>pendingPost=observer);
      const pending=app.logout();
      app.lifecycle.accept(fixtureSession('replacement'),performance.now());app.csrf='new';
      if(failure)pendingPost.error(new Error('old network failure'));else{pendingPost.next(null);pendingPost.complete();}
      await pending;
      assert.equal(app.session().userName,'replacement');assert.equal(app.csrf,'new');app.ngOnDestroy();
    }
    const app=fixture(null);app.csrf='bound';let broadcasts=0;
    app.lifecycle.announceChange=()=>broadcasts++;
    app.http.post=()=>{app.lifecycle.end();return throwError(()=>new HttpErrorResponse({status:401}));};
    await app.logout();assert.equal(app.session(),null);assert.equal(broadcasts,0);app.ngOnDestroy();
  });
  await test('session verification locks on network failure then restores only same identity',async()=>{
    const app=fixture(null); const session=app.session(); let response=async()=>{throw new Error('offline');};
    app.lifecycle.start(()=>response()); await app.lifecycle.verify();
    assert.equal(app.lifecycle.verified(),false); assert.equal(app.inventory(),null);
    response=async()=>refreshFixtureClock(session); await app.lifecycle.verify();
    assert.equal(app.lifecycle.verified(),true);
    response=async()=>({...refreshFixtureClock(session),role:'viewer'}); await app.lifecycle.verify();
    assert.equal(app.session(),null); assert.match(app.error(),/changed/); app.ngOnDestroy();
  });
  await test('metadata rejects malformed, expired or overlong session, login fails closed',async()=>{
    const app=fixture(null); app.session.set(null);
    const user=fixtureSession(); for(const invalid of [null,{}, {...user,mode:'unknown'}, {...user,expiresAtUtc:user.issuedAtUtc},{...user,expiresAtUtc:new Date(Date.now()+21*60000).toISOString()}])assert.equal(validSession(invalid),false);
    app.http.post=()=>of({userName:'fixture',role:'admin'}); await app.login(); assert.equal(app.session(),null);
    app.ngOnDestroy();
  });
  await test('startup rechecks using registered callback and never trusts invalid metadata',async()=>{
    const app=fixture(null); app.session.set(null); const user=fixtureSession();
    app.http.get=path=>of(path.endsWith('csrf')?csrfReply(app,'fresh'):path.endsWith('/me')?user:path.endsWith('audit')?[]:{});
    await app.ngOnInit(); await app.lifecycle.verify(); assert.equal(app.lifecycle.verified(),true);
    app.http.get=path=>of(path.endsWith('csrf')?csrfReply(app,'fresh'):{});
    await app.ngOnInit(); assert.equal(app.session(),null); app.ngOnDestroy();
  });
  await test('late successful audit response cannot repopulate an ended session',async()=>{
    const app=fixture(null);
    app.http.get=path=>path.endsWith('audit')?new Observable(observer=>{
      app.lifecycle.end();observer.next([{when:'late',event:'read',actor:'old'}]);observer.complete();
    }):of({});
    await app.refresh();assert.equal(app.session(),null);assert.deepEqual(app.events(),[]);app.ngOnDestroy();
  });
  await test('late failed inventory read cannot overwrite session-ended message',async()=>{
    const app=fixture(null);app.http.get=()=>{app.lifecycle.end();return throwError(()=>new Error('late'));};
    await app.refresh();assert.equal(app.session(),null);assert.match(app.error(),/expired/);
  });
  console.log(`${passes} passed; ${failures} failed`);
  process.exitCode=failures?1:0;
} finally { if (process.env.WF_KEEP_COVERAGE_SOURCE !== '1') {await rm(output,{force:true}); for(const name of componentFiles)await rm(resolve(cache,name+'.mjs'),{force:true});} }
