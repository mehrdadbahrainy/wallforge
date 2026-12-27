// Loaded only for authoritative inventory reads; pending recovery stays synchronous/eager.
import { RuleCapabilities, RuleSnapshot, NativeProtocol, nativeProtocols, qualifiedVersion, ipv4Only, selector, validNormalizedRule, editableRule, portless, hasPortSets, selectorText } from './firewall-rules-view';
export function validCapabilities(v:unknown):v is RuleCapabilities{
  if(!v||typeof v!=='object')return false;
  const c=v as RuleCapabilities;
  if(c.qualifiedUfwVersion!==qualifiedVersion||!(c.observedUfwVersion===null||typeof c.observedUfwVersion==='string'&&c.observedUfwVersion.length<=128)||
     c.expandedAvailable!==(c.observedUfwVersion===qualifiedVersion)||c.direction!=='in'||!Array.isArray(c.actions)||c.actions.length!==3||c.actions[0]!=='allow'||c.actions[1]!=='deny'||c.actions[2]!=='reject'||
     !Array.isArray(c.broadPortlessProtected)||c.broadPortlessProtected.length!==3||c.broadPortlessProtected[0]!=='any'||c.broadPortlessProtected[1]!=='tcp'||c.broadPortlessProtected[2]!=='udp'||typeof c.warning!=='string'||c.warning.length>1024||
     !Array.isArray(c.protocols)||c.protocols.length!==nativeProtocols.length||
     c.portSelectors!==undefined&&!validPortSelectors(c.portSelectors,c.expandedAvailable))return false;
  const seen=new Set<NativeProtocol>();
  for(const p of c.protocols){
    if(!p||!nativeProtocols.includes(p.protocol)||seen.has(p.protocol)||!Array.isArray(p.families)||p.families.length!==(ipv4Only(p.protocol)?1:2)||p.families[0]!==4||!ipv4Only(p.protocol)&&p.families[1]!==6||
       p.selector!==selector(p.protocol)||p.available!==(p.protocol==='tcp'||p.protocol==='udp'||c.expandedAvailable))return false;
    seen.add(p.protocol);
  }
  return true;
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
    if(r.rule!==null&&!validNormalizedRule(r.rule))return false;
    if(r.rule){
      const rule=r.rule;
      if(r.family!==(rule.family===4?'ipv4':'ipv6')||r.action!==rule.action||r.protocol!==rule.protocol||r.source!==rule.source||r.destination!==rule.destination)return false;
      if(hasPortSets(rule)){if(r.sourcePort!==selectorText(rule.sourcePorts!)||r.destinationPort!==selectorText(rule.destinationPorts!)||!rule.destinationPorts!.length&&!r.protected)return false;}
      else if(portless(rule.protocol)){if(r.sourcePort!==null||r.destinationPort!==null)return false;}
      else if(rule.portStart===null){if(!r.protected||r.destinationPort!=='any'||r.sourcePort!==null&&r.sourcePort!=='any')return false;}
      else if(r.destinationPort!==(rule.portStart===rule.portEnd?String(rule.portStart):rule.portStart+':'+rule.portEnd)||r.sourcePort!==null&&r.sourcePort!=='any')return false;
      if(r.manageable&&!r.protected&&!editableRule(rule,s.ruleCapabilities))return false;
    }else if(r.manageable)return false;
    if(r.enabled){if(r.position!==positions.size+1)return false;positions.add(r.position);}else if(!r.rule)return false;seen.add(r.identity);
  }
  return true;
}
