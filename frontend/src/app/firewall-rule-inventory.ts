// Loaded only for authoritative inventory reads; pending recovery stays synchronous/eager.
import { RuleCapabilities, RuleSnapshot, NativeProtocol, nativeProtocols, ipv4Only, selector, validNormalizedRule, editableRule, portless, hasPortSets, selectorText, validInterface, ruleDirection, ruleInterface, LifecycleReview, validBindings, FirewallRule, sameRule, validRouteLink, routeFamily, hasAnnotations, annotationFields, hasProfile, profileReview } from './firewall-rules-view';
import {qualifiedVersion,isQualifiedUfwVersion,expectedQualifiedUfwVersion} from './ufw-qualified-versions';
export function validCapabilities(v:unknown):v is RuleCapabilities{
  if(!v||typeof v!=='object')return false;
  const c=v as RuleCapabilities;
  if(c.qualifiedUfwVersion!==expectedQualifiedUfwVersion(c.observedUfwVersion)||!(c.observedUfwVersion===null||typeof c.observedUfwVersion==='string'&&c.observedUfwVersion.length<=128)||
     c.expandedAvailable!==isQualifiedUfwVersion(c.observedUfwVersion)||c.direction!=='in'||!Array.isArray(c.actions)||c.actions.length!==3||c.actions[0]!=='allow'||c.actions[1]!=='deny'||c.actions[2]!=='reject'||
     !Array.isArray(c.broadPortlessProtected)||c.broadPortlessProtected.length!==3||c.broadPortlessProtected[0]!=='any'||c.broadPortlessProtected[1]!=='tcp'||c.broadPortlessProtected[2]!=='udp'||typeof c.warning!=='string'||c.warning.length>1024||
     !Array.isArray(c.protocols)||c.protocols.length!==nativeProtocols.length||
     c.portSelectors!==undefined&&!validPortSelectors(c.portSelectors,c.expandedAvailable)||c.directionSelectors!==undefined&&(!validDirectionSelectors(c.directionSelectors,c.expandedAvailable)||c.directionSelectors.available&&!c.portSelectors?.available)||!validRouteCapability(c)||!validAnnotationCapability(c)||!validProfileCapability(c))return false;
  const seen=new Set<NativeProtocol>();
  for(const p of c.protocols){
    if(!p||!nativeProtocols.includes(p.protocol)||seen.has(p.protocol)||!Array.isArray(p.families)||p.families.length!==(ipv4Only(p.protocol)?1:2)||p.families[0]!==4||!ipv4Only(p.protocol)&&p.families[1]!==6||
       p.selector!==selector(p.protocol)||p.available!==(p.protocol==='tcp'||p.protocol==='udp'||c.expandedAvailable&&(p.protocol!=='vrrp'||c.observedUfwVersion===qualifiedVersion)))return false;
    seen.add(p.protocol);
  }
  return true;
}
function validProfileCapability(c:RuleCapabilities):boolean{
 const p=c.applicationProfileSelectors;if(p===undefined)return true;
 return !!p&&Object.keys(p).length===9&&typeof p.available==='boolean'&&(p.catalogSha256===null||digest(p.catalogSha256))&&(!p.available||c.expandedAvailable&&c.routeSelectors?.reloadPolicyQualified===true&&digest(p.catalogSha256))&&JSON.stringify(p.directions)==='["in"]'&&JSON.stringify(p.protocols)==='["tcp","udp"]'&&p.singleDestinationPort===true&&p.requiresExplicitNetworks===true&&p.requiresDefinitionDigest===true&&p.requiresSourceDigest===true&&p.profileDefinitionWrites===false;
}
function validAnnotationCapability(c:RuleCapabilities):boolean{
 const a=c.annotationSelectors;if(a===undefined)return true;
 return !!a&&typeof a.available==='boolean'&&(!a.available||c.expandedAvailable)&&JSON.stringify(a.logModes)==='["none","log","log-all"]'&&a.commentMaxUtf8Bytes===96&&JSON.stringify(a.protocols)==='["tcp","udp"]'&&JSON.stringify(a.directions)==='["in","out"]'&&a.rateLimitPerMinute===3&&a.rateLimitBurst===10&&a.commentMetadataOnly===true;
}
function validDirectionSelectors(v:unknown,available:boolean):boolean{
 if(!v||typeof v!=='object')return false;
 const d=v as RuleCapabilities['directionSelectors'];
 if(!d||d.available!==available||d.outboundRequiresBothPorts!==true||typeof d.routeAvailable!=='boolean'||!Array.isArray(d.directions)||d.directions.length!==2||d.directions[0]!=='in'||d.directions[1]!=='out'||typeof d.interfaceAvailable!=='boolean'||d.interfaceAvailable&&!available||!Array.isArray(d.interfaces)||d.interfaces.length>256)return false;
 const names=new Set<string>(),indices=new Set<number>();
 for(const i of d.interfaces){if(!i||!validInterface(i.name)||!Number.isSafeInteger(i.index)||i.index<=0||names.has(i.name)||indices.has(i.index))return false;names.add(i.name);indices.add(i.index);}
 return true;
}
function validRouteCapability(c:RuleCapabilities):boolean{
 const r=c.routeSelectors,d=c.directionSelectors;
 if(r===undefined)return !d?.routeAvailable;
 if(!r||!d||d.routeAvailable!==r.available||r.available&&!d.interfaceAvailable||typeof r.available!=='boolean'||r.requiresDistinctInterfaces!==true||r.requiresBothPorts!==true||r.requiresExplicitNetworks!==true||r.forwardingReadOnly!==true||
    typeof r.reloadPolicyQualified!=='boolean'||typeof r.liveReloadQualified!=='boolean'||r.liveReloadQualified&&!r.reloadPolicyQualified||
    (r.reloadPolicyQualified?(!digest(r.reloadPolicyDigest)||r.configuredDefaultPolicy!=='drop'):(r.reloadPolicyDigest!==null||r.configuredDefaultPolicy!==null))||
    !Array.isArray(r.protocols)||r.protocols.length!==2||r.protocols[0]!=='tcp'||r.protocols[1]!=='udp'||!Array.isArray(r.families)||r.families.length!==2)return false;
 return r.families.every((f,k)=>{
   if(!f||f.family!==(k===0?4:6)||!['enabled','disabled','unavailable'].includes(f.forwarding)||!Array.isArray(f.eligibleInterfaces)||f.eligibleInterfaces.length>256||f.forwarding!=='enabled'&&f.eligibleInterfaces.length)return false;
   const names=new Set<string>();
   for(const i of f.eligibleInterfaces){if(!i||!validRouteLink(i.name)||names.has(i.name)||!d.interfaces.some(x=>x.name===i.name&&x.index===i.index))return false;names.add(i.name);}
   return f.available===(c.expandedAvailable&&r.reloadPolicyQualified&&r.liveReloadQualified&&f.forwarding==='enabled'&&names.size>=2);
 })&&r.available===r.families.some(f=>f.available);
}
function validPortSelectors(v:unknown,available:boolean):boolean{
 if(!v||typeof v!=='object')return false;
 const p=v as RuleCapabilities['portSelectors'];
 return !!p&&p.available===available&&Array.isArray(p.protocols)&&p.protocols.length===2&&p.protocols[0]==='tcp'&&p.protocols[1]==='udp'&&p.maxUnitsPerSelector===15&&p.rangeUnits===2&&p.sourceOptional===true&&p.destinationRequired===true&&p.numericOnly===true;
}
const text=(value:unknown,max=512):value is string|null=>value===null||(typeof value==='string'&&value.length<=max);
const digest=(value:unknown):value is string=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
export function validRuleSnapshot(value:unknown):value is RuleSnapshot{
  if(!value||typeof value!=='object')return false;
  const s=value as RuleSnapshot;
  if(!digest(s.snapshot)||typeof s.toggleSupported!=='boolean'||!Array.isArray(s.rules)||s.rules.length>256||(s.ruleCapabilities!==undefined&&!validCapabilities(s.ruleCapabilities)))return false;
  const seen=new Set<string>(),positions=new Set<number>();let logical=0;
  for(const r of s.rules){
    logical++;
    if(!r||(r.enabled?typeof r.position!=='number'||!Number.isInteger(r.position)||r.position<1||r.position>256||positions.has(r.position):r.position!==null||!s.toggleSupported)||(s.toggleSupported?r.logicalPosition!==logical:r.logicalPosition!==undefined&&r.logicalPosition!==logical)||!digest(r.identity)||seen.has(r.identity)||!['ipv4','ipv6','unknown'].includes(r.family)||![null,'allow','deny','reject'].includes(r.action)||!(r.protocol===null||nativeProtocols.includes(r.protocol))||!text(r.source,128)||!text(r.destination,128)||!text(r.sourcePort,128)||!text(r.destinationPort,128)||typeof r.enabled!=='boolean'||typeof r.manageable!=='boolean'||typeof r.protected!=='boolean'||!text(r.reason)||!text(r.raw))return false;
    if((r.direction!==undefined||r.interface!==undefined)&&(![null,'in','out','route'].includes(r.direction??null)||r.direction===undefined||r.interface===undefined||r.interface!==null&&!validInterface(r.interface)))return false;
    if(r.direction==='route'?(r.interface!==null||!validRouteLink(r.inputInterface)||!validRouteLink(r.outputInterface)||r.inputInterface===r.outputInterface):r.inputInterface!=null||r.outputInterface!=null)return false;
    if(r.rule!==null&&(!validNormalizedRule(r.rule)||annotationFields(r.rule)&&!hasAnnotations(r.rule)))return false;
    if(r.rule){
      const rule=r.rule;
      if((r.direction!==undefined||r.interface!==undefined)&&(r.direction!==ruleDirection(rule)||r.interface!==ruleInterface(rule))||rule.direction!==undefined&&r.direction===undefined||rule.direction==='route'&&(r.inputInterface!==rule.inputInterface||r.outputInterface!==rule.outputInterface))return false;
      if(r.family!==(rule.family===4?'ipv4':'ipv6')||r.action!==rule.action||r.protocol!==rule.protocol||r.source!==rule.source||r.destination!==rule.destination)return false;
      if(hasPortSets(rule)){if(r.sourcePort!==selectorText(rule.sourcePorts!)||r.destinationPort!==selectorText(rule.destinationPorts!)||!rule.destinationPorts!.length&&!r.protected)return false;}
      else if(portless(rule.protocol)){if(r.sourcePort!==null||r.destinationPort!==null)return false;}
      else if(rule.portStart===null){if(!r.protected||r.destinationPort!=='any'||r.sourcePort!==null&&r.sourcePort!=='any')return false;}
      else if(r.destinationPort!==(rule.portStart===rule.portEnd?String(rule.portStart):rule.portStart+':'+rule.portEnd)||r.sourcePort!==null&&r.sourcePort!=='any')return false;
      if(r.manageable&&!r.protected&&!editableRule(rule,s.ruleCapabilities))return false;
    }else if(r.manageable||r.direction!==undefined&&(r.direction!==null||r.interface!==null))return false;
    if(r.enabled){if(r.position!==positions.size+1)return false;positions.add(r.position);}else if(!r.rule)return false;seen.add(r.identity);
  }
  const cap=s.ruleCapabilities;
  if(s.rules.some(r=>r.enabled&&hasProfile(r.rule))&&(cap?.annotationSelectors?.available||cap?.routeSelectors?.available))return false;
  if(s.rules.some(r=>r.enabled&&(hasAnnotations(r.rule)||r.direction==='route'))&&cap?.applicationProfileSelectors?.available)return false;
  return true;
}

// The already lazy inventory module compares exact preview binding to the UI-observed
// name/index, including both selected and resulting interfaces after a replacement.
export function previewBindingsMatch(p:LifecycleReview,cap:RuleCapabilities|undefined,selected?:FirewallRule|null):boolean{
 return (!selected||!selected.direction&&!p.resultRule?.direction&&!hasAnnotations(selected)&&!hasAnnotations(p.resultRule)&&!hasProfile(selected)&&!hasProfile(p.resultRule)||sameRule(selected,p.selectedRule))&&validBindings(p)&&(p.routeBindings??[]).every(b=>cap?.routeSelectors?.liveReloadQualified===true&&b.reloadPolicyDigest===cap.routeSelectors.reloadPolicyDigest&&[b.inputInterface,b.outputInterface].every(n=>routeFamily(cap,b.family)?.eligibleInterfaces.some(i=>i.name===n&&i.index===p.interfaceBindings?.[n])))&&Object.entries(p.interfaceBindings??{}).every(([name,index])=>cap?.directionSelectors?.interfaceAvailable===true&&cap.directionSelectors.interfaces.some(i=>i.name===name&&i.index===index));
}
