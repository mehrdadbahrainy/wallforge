export const nativeProtocols = ['tcp','udp','any','ipv6','esp','ah','igmp','gre','vrrp'] as const;
export type NativeProtocol = typeof nativeProtocols[number];
export interface FirewallRule {
  family: 4 | 6; action: 'allow' | 'deny' | 'reject'; protocol: NativeProtocol;
  source: string; destination: string; portStart: number|null; portEnd: number|null;
}
type Selector = 'destination-single-or-range'|'destination-single-tcp-udp'|'portless';
export interface ProtocolCapability {protocol:NativeProtocol;families:number[];selector:Selector;available:boolean;}
export interface RuleCapabilities {
  qualifiedUfwVersion:string;observedUfwVersion:string|null;expandedAvailable:boolean;actions:string[];direction:string;
  protocols:ProtocolCapability[];broadPortlessProtected:string[];warning:string;
}
const qualifiedVersion='0.36.2-6';
const ipv4Only=(p:NativeProtocol)=>p==='ipv6'||p==='igmp';
export const portless=(p:NativeProtocol)=>p!=='tcp'&&p!=='udp'&&p!=='any';
const selector=(p:NativeProtocol):Selector=>portless(p)?'portless':p==='any'?'destination-single-tcp-udp':'destination-single-or-range';
const acceptsFamily=(p:NativeProtocol,f:number)=>f===4||f===6&&!ipv4Only(p);
const legacyProtocols:ProtocolCapability[]=[{protocol:'tcp',families:[4,6],selector:'destination-single-or-range',available:true},{protocol:'udp',families:[4,6],selector:'destination-single-or-range',available:true}];
export function protocolOptions(cap:RuleCapabilities|undefined,f:number):ProtocolCapability[]{
  return (cap?.protocols??legacyProtocols).filter(p=>p.available&&p.families.includes(f));
}
export function protocolLabel(p:NativeProtocol|null):string{
  return p==='any'?'Any (TCP + UDP)':p==='ipv6'?'IPv6 encapsulation (IP protocol 41)':p?.toUpperCase()??'Unknown';
}
export function ruleDescription(r:FirewallRule):string{
  const ports=portless(r.protocol)?' · No port selector':r.portStart===null?' · All ports':r.portStart===r.portEnd?' port '+r.portStart:' ports '+r.portStart+'-'+r.portEnd;
  return r.action+' '+(r.protocol==='any'&&r.portStart===null?'Any IP protocol':protocolLabel(r.protocol))+' IPv'+r.family+' '+r.source+' → '+r.destination+ports;
}
export function validCapabilities(v:unknown):v is RuleCapabilities{
  if(!v||typeof v!=='object')return false;
  const c=v as RuleCapabilities;
  if(c.qualifiedUfwVersion!==qualifiedVersion||!(c.observedUfwVersion===null||typeof c.observedUfwVersion==='string'&&c.observedUfwVersion.length<=128)||
     c.expandedAvailable!==(c.observedUfwVersion===qualifiedVersion)||c.direction!=='in'||!Array.isArray(c.actions)||c.actions.join(',')!=='allow,deny,reject'||
     !Array.isArray(c.broadPortlessProtected)||c.broadPortlessProtected.join(',')!=='any,tcp,udp'||typeof c.warning!=='string'||c.warning.length>1024||
     !Array.isArray(c.protocols)||c.protocols.length!==nativeProtocols.length)return false;
  const seen=new Set<NativeProtocol>();
  for(const p of c.protocols){
    if(!p||!nativeProtocols.includes(p.protocol)||seen.has(p.protocol)||!Array.isArray(p.families)||p.families.join(',')!==(ipv4Only(p.protocol)?'4':'4,6')||
       p.selector!==selector(p.protocol)||p.available!==(p.protocol==='tcp'||p.protocol==='udp'||c.expandedAvailable))return false;
    seen.add(p.protocol);
  }
  return true;
}
export function editableRule(r:unknown,cap:RuleCapabilities|undefined):r is FirewallRule{
  return validNormalizedRule(r)&&protocolOptions(cap,r.family).some(p=>p.protocol===r.protocol)&&(portless(r.protocol)||r.portStart!==null);
}
export interface RuleRow {
  position:number|null; logicalPosition?:number; identity:string; family:'ipv4'|'ipv6'|'unknown';
  action:'allow'|'deny'|'reject'|null; protocol:NativeProtocol|null;
  source:string|null;destination:string|null;sourcePort:string|null;destinationPort:string|null;
  enabled:boolean;manageable:boolean;protected:boolean;reason:string|null;raw:string|null;rule:FirewallRule|null;
}
export interface RuleSnapshot {snapshot:string;rules:RuleRow[];toggleSupported:boolean;ruleCapabilities?:RuleCapabilities;}
export type RowOperation='update'|'delete'|'rule-enable'|'rule-disable'|'rule-discard';
const text=(value:unknown,max=512):value is string|null=>value===null||(typeof value==='string'&&value.length<=max);
const digest=(value:unknown):value is string=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const port=(value:unknown):value is number=>typeof value==='number'&&Number.isInteger(value)&&value>=1&&value<=65535;
export function validNormalizedRule(v:unknown):v is FirewallRule{
  if(!v||typeof v!=='object')return false;
  const r=v as FirewallRule;
  return nativeProtocols.includes(r.protocol)&&acceptsFamily(r.protocol,r.family)&&['allow','deny','reject'].includes(r.action)&&typeof r.source==='string'&&!!r.source&&r.source.length<=64&&typeof r.destination==='string'&&!!r.destination&&r.destination.length<=64&&
   (r.portStart===null&&r.portEnd===null||!portless(r.protocol)&&port(r.portStart)&&port(r.portEnd)&&r.portStart<=r.portEnd&&(r.protocol!=='any'||r.portStart===r.portEnd));
}
export function validRuleSnapshot(value:unknown):value is RuleSnapshot{
  if(!value||typeof value!=='object')return false;
  const s=value as RuleSnapshot;
  if(!digest(s.snapshot)||typeof s.toggleSupported!=='boolean'||!Array.isArray(s.rules)||s.rules.length>256||(s.ruleCapabilities!==undefined&&!validCapabilities(s.ruleCapabilities)))return false;
  const seen=new Set<string>(),positions=new Set<number>();let logical=0;
  for(const r of s.rules){
    logical++;
    if(!r||(r.enabled?typeof r.position!=='number'||!Number.isInteger(r.position)||r.position<1||r.position>256||positions.has(r.position):r.position!==null||!s.toggleSupported)||(s.toggleSupported?r.logicalPosition!==logical:r.logicalPosition!==undefined&&r.logicalPosition!==logical)||!digest(r.identity)||seen.has(r.identity)||!['ipv4','ipv6','unknown'].includes(r.family)||![null,'allow','deny','reject'].includes(r.action)||!(r.protocol===null||nativeProtocols.includes(r.protocol))||!text(r.source,128)||!text(r.destination,128)||!text(r.sourcePort,64)||!text(r.destinationPort,64)||typeof r.enabled!=='boolean'||typeof r.manageable!=='boolean'||typeof r.protected!=='boolean'||!text(r.reason)||!text(r.raw))return false;
    if(r.rule!==null&&!validNormalizedRule(r.rule))return false;
    if(r.rule){
      const rule=r.rule;
      if(r.family!==(rule.family===4?'ipv4':'ipv6')||r.action!==rule.action||r.protocol!==rule.protocol||r.source!==rule.source||r.destination!==rule.destination)return false;
      if(portless(rule.protocol)){if(r.sourcePort!==null||r.destinationPort!==null)return false;}
      else if(rule.portStart===null){if(!r.protected||r.destinationPort!=='any')return false;}
      else if(r.destinationPort!==(rule.portStart===rule.portEnd?String(rule.portStart):rule.portStart+':'+rule.portEnd))return false;
      if(r.manageable&&!r.protected&&!editableRule(rule,s.ruleCapabilities))return false;
    }else if(r.manageable)return false;
    if(r.enabled){if(r.position!==positions.size+1)return false;positions.add(r.position);}else if(!r.rule)return false;seen.add(r.identity);
  }
  return true;
}
export function rowActionAllowed(r:RuleRow,op:RowOperation,toggleSupported:boolean):boolean{
  if(!r.manageable||r.protected||!r.rule||!portless(r.rule.protocol)&&r.rule.portStart===null)return false;
  if(op==='rule-enable'||op==='rule-discard')return toggleSupported&&!r.enabled;
  if(op==='rule-disable')return toggleSupported&&r.enabled;
  return r.enabled;
}
export function filterRules(rows:RuleRow[],query:string,family:string,action:string,state:string):RuleRow[]{
  const q=query.trim().toLocaleLowerCase();return rows.filter(r=>{
    const haystack=[r.logicalPosition,r.position,r.family,r.action,r.protocol,r.source,r.destination,r.sourcePort,r.destinationPort,r.reason,r.enabled?'enabled':'disabled',r.protected?'protected':'',r.manageable?'managed':'unmanaged'].join(' ').toLocaleLowerCase();
    return (!q||haystack.includes(q))&&(!family||r.family===family)&&(!action||r.action===action)&&(!state||(state==='protected'?r.protected:state==='unmanaged'?!r.manageable:state==='enabled'?r.enabled:!r.enabled));
  });
}
// Raw before/after snapshots are diagnostics only. Remove the displayed number solely for
// textual diff display so a delete's subsequent renumbering isn't mistaken for edits.
// This does not derive identities or normalized fields and never feeds a mutation request.
export function snapshotChanges(before:string[],after:string[]):{removed:string[];added:string[]}{
  const shown=(line:string)=>line.replace(/^\[\s*\d+\]\s*/, '');
  const delta=(left:string[],right:string[])=>{const counts=new Map<string,number>();for(const line of right){const k=shown(line);counts.set(k,(counts.get(k)??0)+1);}const result=[];for(const line of left){const k=shown(line);const n=counts.get(k)??0;if(n>0)counts.set(k,n-1);else result.push(line);}return result;};
  return {removed:delta(before,after),added:delta(after,before)};
}

export function ruleNumber(r:RuleRow):number|null{return r.logicalPosition??r.position;}
export interface DesiredTransition {before:'active'|'disabled'|'absent';after:'active'|'disabled'|'absent'}
export interface LifecycleReview {operation?:string;selectedRule?:FirewallRule|null;resultRule?:FirewallRule|null;logicalPosition?:number|null;desiredTransition?:DesiredTransition}
export const isLifecycle=(op:string|undefined):boolean=>op==='rule-disable'||op==='rule-enable'||op==='rule-discard'||op==='delete';
export function sameRule(a:FirewallRule|undefined|null,b:FirewallRule|undefined|null):boolean{return !!a&&!!b&&a.family===b.family&&a.action===b.action&&a.protocol===b.protocol&&a.source===b.source&&a.destination===b.destination&&a.portStart===b.portStart&&a.portEnd===b.portEnd;}
export function validLifecycle(p:LifecycleReview):boolean{
  if(p.operation==='create'||p.operation==='update')return validNormalizedRule(p.resultRule)&&(portless(p.resultRule.protocol)||p.resultRule.portStart!==null);
  if(!isLifecycle(p.operation))return true;
  const r=p.selectedRule,t=p.desiredTransition,n=p.logicalPosition;
  return validNormalizedRule(r)&&(portless(r.protocol)||r.portStart!==null)&&typeof n==='number'&&Number.isInteger(n)&&n>=1&&n<=256&&!!t&&
    (p.operation==='delete'?t.before==='active'&&t.after==='absent':p.operation==='rule-disable'?t.before==='active'&&t.after==='disabled':t.before==='disabled'&&t.after===(p.operation==='rule-enable'?'active':'absent'))&&
    (p.operation==='rule-enable'?sameRule(r,p.resultRule):p.resultRule===null);
}
