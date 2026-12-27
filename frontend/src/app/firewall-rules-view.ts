export const nativeProtocols = ['tcp','udp','any','ipv6','esp','ah','igmp','gre','vrrp'] as const;
export type NativeProtocol = typeof nativeProtocols[number];
export type PortInterval=[number,number];
export type HostDirection='in'|'out';
export interface InterfaceChoice {name:string;index:number;}
export interface DirectionCapability {available:boolean;directions:HostDirection[];outboundRequiresBothPorts:boolean;routeAvailable:boolean;interfaceAvailable:boolean;interfaces:InterfaceChoice[];}
export interface FirewallRule {
  family: 4 | 6; action: 'allow' | 'deny' | 'reject'; protocol: NativeProtocol;
  source: string; destination: string; portStart: number|null; portEnd: number|null; sourcePorts?:PortInterval[]; destinationPorts?:PortInterval[]; direction?:HostDirection; interface?:string|null;
}
type Selector = 'destination-single-or-range'|'destination-single-tcp-udp'|'portless';
export interface ProtocolCapability {protocol:NativeProtocol;families:number[];selector:Selector;available:boolean;}
export interface PortSelectorCapability {available:boolean;protocols:string[];maxUnitsPerSelector:number;rangeUnits:number;sourceOptional:boolean;destinationRequired:boolean;numericOnly:boolean;}
export interface RuleCapabilities {
  qualifiedUfwVersion:string;observedUfwVersion:string|null;expandedAvailable:boolean;actions:string[];direction:string;
  protocols:ProtocolCapability[];broadPortlessProtected:string[];warning:string;portSelectors?:PortSelectorCapability;directionSelectors?:DirectionCapability;
}
export const ruleDirection=(r:FirewallRule)=>r.direction??'in';
export const ruleInterface=(r:FirewallRule)=>r.interface??null;
export const validInterface=(v:unknown):v is string=>typeof v==='string'&&v!=='lo'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/.test(v);
export const sameScope=(a:FirewallRule,b:FirewallRule)=>a.direction===b.direction&&a.interface===b.interface;
export const qualifiedVersion='0.36.2-6';
export const ipv4Only=(p:NativeProtocol)=>p==='ipv6'||p==='igmp';
export const portless=(p:NativeProtocol)=>p!=='tcp'&&p!=='udp'&&p!=='any';
export const selector=(p:NativeProtocol):Selector=>portless(p)?'portless':p==='any'?'destination-single-tcp-udp':'destination-single-or-range';
const acceptsFamily=(p:NativeProtocol,f:number)=>f===4||f===6&&!ipv4Only(p);
const legacyProtocols:ProtocolCapability[]=[{protocol:'tcp',families:[4,6],selector:'destination-single-or-range',available:true},{protocol:'udp',families:[4,6],selector:'destination-single-or-range',available:true}];
export function protocolOptions(cap:RuleCapabilities|undefined,f:number):ProtocolCapability[]{
  return (cap?.protocols??legacyProtocols).filter(p=>p.available&&p.families.includes(f));
}
export function protocolLabel(p:NativeProtocol|null):string{
  return p==='any'?'Any (TCP + UDP)':p==='ipv6'?'IPv6 encapsulation (IP protocol 41)':p?.toUpperCase()??'Unknown';
}
export function ruleDescription(r:FirewallRule):string{
  const ports=hasPortSets(r)?' · Source ports '+selectorText(r.sourcePorts??[])+' · Destination ports '+selectorText(r.destinationPorts??[]):portless(r.protocol)?' · No port selector':r.portStart===null?' · All ports':r.portStart===r.portEnd?' port '+r.portStart:' ports '+r.portStart+'-'+r.portEnd;
  return r.action+' '+(r.protocol==='any'&&r.portStart===null?'Any IP protocol':protocolLabel(r.protocol))+' IPv'+r.family+' '+r.source+' → '+r.destination+ports+(r.direction?' · '+(r.direction==='out'?'Outgoing':'Incoming')+(r.interface?' on '+r.interface:' · Any interface'):'');
}
export function editableRule(r:unknown,cap:RuleCapabilities|undefined):r is FirewallRule{
  return validNormalizedRule(r)&&protocolOptions(cap,r.family).some(p=>p.protocol===r.protocol)&&hasDestination(r)&&(!hasPortSets(r)||cap?.portSelectors?.available===true)&&
  (!r.direction||cap?.directionSelectors?.available===true)&&(!r.interface||cap?.directionSelectors?.interfaceAvailable===true&&cap.directionSelectors.interfaces.some(i=>i.name===r.interface));
}
export interface RuleRow {
  position:number|null; logicalPosition?:number; identity:string; family:'ipv4'|'ipv6'|'unknown';
  action:'allow'|'deny'|'reject'|null; protocol:NativeProtocol|null;direction?:HostDirection|null;interface?:string|null;
  source:string|null;destination:string|null;sourcePort:string|null;destinationPort:string|null;
  enabled:boolean;manageable:boolean;protected:boolean;reason:string|null;raw:string|null;rule:FirewallRule|null;
}
export interface RuleSnapshot {snapshot:string;rules:RuleRow[];toggleSupported:boolean;ruleCapabilities?:RuleCapabilities;}
export type RowOperation='update'|'delete'|'rule-enable'|'rule-disable'|'rule-discard';
const port=(value:unknown):value is number=>typeof value==='number'&&Number.isInteger(value)&&value>=1&&value<=65535;
export const hasPortSets=(r:FirewallRule)=>r.sourcePorts!==undefined||r.destinationPorts!==undefined;
export function validPortSet(v:unknown):v is PortInterval[]{
  if(!Array.isArray(v)||v.length>15)return false;
  let units=0,previous=0;
  for(const p of v){if(!Array.isArray(p)||p.length!==2||!port(p[0])||!port(p[1])||p[0]>p[1]||p[0]<=previous)return false;units+=p[0]===p[1]?1:2;previous=p[1];}
  return units<=15;
}
export function selectorText(v:PortInterval[]):string{return v.map(([a,b])=>a===b?String(a):a+':'+b).join(',')||'any';}
export const hasDestination=(r:FirewallRule)=>r.direction==='out'?!!r.sourcePorts?.length&&!!r.destinationPorts?.length:portless(r.protocol)||(hasPortSets(r)?!!r.destinationPorts?.length:r.portStart!==null);
export function samePortSelectors(a:FirewallRule,b:FirewallRule):boolean{
  return a.portStart===b.portStart&&a.portEnd===b.portEnd&&selectorText(a.sourcePorts??[])===selectorText(b.sourcePorts??[])&&selectorText(a.destinationPorts??[])===selectorText(b.destinationPorts??[]);
}
export function validNormalizedRule(v:unknown):v is FirewallRule{
  if(!v||typeof v!=='object')return false;
  const r=v as FirewallRule;
  return ((r.direction===undefined&&r.interface===undefined)||((r.direction==='in'||r.direction==='out')&&(r.interface===null||validInterface(r.interface))&&(r.direction==='out'||r.interface!==null)))&&nativeProtocols.includes(r.protocol)&&acceptsFamily(r.protocol,r.family)&&['allow','deny','reject'].includes(r.action)&&typeof r.source==='string'&&!!r.source&&r.source.length<=64&&typeof r.destination==='string'&&!!r.destination&&r.destination.length<=64&&
   (hasPortSets(r)?(r.protocol==='tcp'||r.protocol==='udp')&&r.portStart===null&&r.portEnd===null&&validPortSet(r.sourcePorts)&&validPortSet(r.destinationPorts)&&(r.sourcePorts.length>0||r.destinationPorts.length>1):
   r.portStart===null&&r.portEnd===null||!portless(r.protocol)&&port(r.portStart)&&port(r.portEnd)&&r.portStart<=r.portEnd&&(r.protocol!=='any'||r.portStart===r.portEnd));
}
export function rowActionAllowed(r:RuleRow,op:RowOperation,toggleSupported:boolean):boolean{
  if(!r.manageable||r.protected||!r.rule||!hasDestination(r.rule))return false;
  if(op==='rule-enable'||op==='rule-discard')return toggleSupported&&!r.enabled;
  if(op==='rule-disable')return toggleSupported&&r.enabled;
  return r.enabled;
}
export function rowDirection(r:RuleRow):HostDirection|null{return r.direction??(r.rule?ruleDirection(r.rule):null);}
export function rowInterface(r:RuleRow):string|null{return r.interface??(r.rule?ruleInterface(r.rule):null);}
export function filterRules(rows:RuleRow[],query:string,family:string,action:string,state:string,direction='',iface=''):RuleRow[]{
  const q=query.trim().toLocaleLowerCase();return rows.filter(r=>{
    const haystack=[r.logicalPosition,r.position,r.family,r.action,r.protocol,r.source,r.destination,r.sourcePort,r.destinationPort,rowDirection(r),rowInterface(r),rowDirection(r)==='out'?'outgoing':rowDirection(r)==='in'?'incoming':'unknown',r.reason,r.enabled?'enabled':'disabled',r.protected?'protected':'',r.manageable?'managed':'unmanaged'].join(' ').toLocaleLowerCase();
    return (!q||haystack.includes(q))&&(!family||r.family===family)&&(!action||r.action===action)&&(!direction||(rowDirection(r)??'unknown')===direction)&&(!iface||(rowInterface(r)??(rowDirection(r)?'*':'?'))===iface)&&(!state||(state==='protected'?r.protected:state==='unmanaged'?!r.manageable:state==='enabled'?r.enabled:!r.enabled));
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
export interface LifecycleReview {operation?:string;selectedRule?:FirewallRule|null;resultRule?:FirewallRule|null;logicalPosition?:number|null;desiredTransition?:DesiredTransition;interfaceBindings?:Record<string,number>;protectedPorts?:number[]}
export const isLifecycle=(op:string|undefined):boolean=>op==='rule-disable'||op==='rule-enable'||op==='rule-discard'||op==='delete';
export function sameRule(a:FirewallRule|undefined|null,b:FirewallRule|undefined|null):boolean{return validNormalizedRule(a)&&validNormalizedRule(b)&&a.family===b.family&&a.action===b.action&&a.protocol===b.protocol&&a.source===b.source&&a.destination===b.destination&&samePortSelectors(a,b)&&sameScope(a,b);}
export function validBindings(p:LifecycleReview):boolean{
  const names=[...new Set([p.selectedRule?.interface,p.resultRule?.interface].filter(validInterface))];
  const b=p.interfaceBindings;
  if(b===undefined)return !names.length;
  return !!b&&typeof b==='object'&&!Array.isArray(b)&&Object.keys(b).length===names.length&&names.every(n=>Object.hasOwn(b,n)&&Number.isSafeInteger(b[n])&&b[n]>0);
}
export const bindingsText=(p:LifecycleReview)=>Object.entries(p.interfaceBindings??{}).map(([name,index])=>' · Interface '+name+' (#'+index+')').join('');
export function validLifecycle(p:LifecycleReview):boolean{
  if(!validBindings(p))return false;
  for(const r of [p.selectedRule,p.resultRule])if(r?.direction==='out'&&(!validNormalizedRule(r)||!hasDestination(r)||!Array.isArray(p.protectedPorts)||!p.protectedPorts.length||p.protectedPorts.some(n=>!port(n)||[...r.sourcePorts!,...r.destinationPorts!].some(([a,b])=>n>=a&&n<=b))))return false;
  if(p.operation==='create'||p.operation==='update')return validNormalizedRule(p.resultRule)&&hasDestination(p.resultRule);
  if(!isLifecycle(p.operation))return true;
  const r=p.selectedRule,t=p.desiredTransition,n=p.logicalPosition;
  return validNormalizedRule(r)&&hasDestination(r)&&typeof n==='number'&&Number.isInteger(n)&&n>=1&&n<=256&&!!t&&
    (p.operation==='delete'?t.before==='active'&&t.after==='absent':p.operation==='rule-disable'?t.before==='active'&&t.after==='disabled':t.before==='disabled'&&t.after===(p.operation==='rule-enable'?'active':'absent'))&&
    (p.operation==='rule-enable'?sameRule(r,p.resultRule):p.resultRule===null);
}
