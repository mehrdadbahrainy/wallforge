export const nativeProtocols = ['tcp','udp','any','ipv6','esp','ah','igmp','gre','vrrp'] as const;
export type NativeProtocol = typeof nativeProtocols[number];
export type PortInterval=[number,number];
export type HostDirection='in'|'out';
export type RuleDirection=HostDirection|'route';
export interface InterfaceChoice {name:string;index:number;}
export interface DirectionCapability {available:boolean;directions:HostDirection[];outboundRequiresBothPorts:boolean;routeAvailable:boolean;interfaceAvailable:boolean;interfaces:InterfaceChoice[];}
export interface RouteFamily {family:4|6;forwarding:'enabled'|'disabled'|'unavailable';available:boolean;eligibleInterfaces:InterfaceChoice[];}
export interface RouteCapability {available:boolean;protocols:string[];requiresDistinctInterfaces:boolean;requiresBothPorts:boolean;requiresExplicitNetworks:boolean;forwardingReadOnly:boolean;reloadPolicyQualified:boolean;liveReloadQualified:boolean;reloadPolicyDigest:string|null;configuredDefaultPolicy:'drop'|null;families:RouteFamily[];}
export interface RouteBinding {family:4|6;inputInterface:string;outputInterface:string;forwarding:true;reloadPolicyDigest:string;}
export type LogMode='none'|'log'|'log-all';
export interface AnnotationCapability {available:boolean;logModes:LogMode[];commentMaxUtf8Bytes:number;protocols:string[];directions:HostDirection[];rateLimitPerMinute:number;rateLimitBurst:number;commentMetadataOnly:boolean;}
export interface ProfileCapability {available:boolean;catalogSha256:string|null;directions:['in'];protocols:['tcp','udp'];singleDestinationPort:true;requiresExplicitNetworks:true;requiresDefinitionDigest:true;requiresSourceDigest:true;profileDefinitionWrites:false;}
export interface ProfileBinding {applicationProfile:string;profileDefinitionSha256:string;profileSourceSha256:string;protocol:'tcp'|'udp';portStart:number;portEnd:number;}
export interface ProfileProof {catalogSha256:string;protectedPorts:number[];bindings:ProfileBinding[];}
export interface FirewallRule {
  applicationProfile?:string;profileDefinitionSha256?:string;profileSourceSha256?:string;
  logMode?:LogMode;comment?:string|null;
  family: 4 | 6; action: 'allow' | 'deny' | 'reject'; protocol: NativeProtocol;
  source: string; destination: string; portStart: number|null; portEnd: number|null; sourcePorts?:PortInterval[]; destinationPorts?:PortInterval[]; direction?:RuleDirection; interface?:string|null;inputInterface?:string;outputInterface?:string;
}
type Selector = 'destination-single-or-range'|'destination-single-tcp-udp'|'portless';
export interface ProtocolCapability {protocol:NativeProtocol;families:number[];selector:Selector;available:boolean;}
export interface PortSelectorCapability {available:boolean;protocols:string[];maxUnitsPerSelector:number;rangeUnits:number;sourceOptional:boolean;destinationRequired:boolean;numericOnly:boolean;}
export interface RuleCapabilities {
  qualifiedUfwVersion:string;observedUfwVersion:string|null;expandedAvailable:boolean;actions:string[];direction:string;
  protocols:ProtocolCapability[];broadPortlessProtected:string[];warning:string;portSelectors?:PortSelectorCapability;directionSelectors?:DirectionCapability;routeSelectors?:RouteCapability;annotationSelectors?:AnnotationCapability;applicationProfileSelectors?:ProfileCapability;
}
export const hasAnnotations=(r:FirewallRule|null|undefined)=>!!r&&(r.logMode!==undefined&&r.logMode!=='none'||r.comment!=null);
export const hasProfile=(r:FirewallRule|null|undefined)=>!!r&&(r.applicationProfile!==undefined||r.profileDefinitionSha256!==undefined||r.profileSourceSha256!==undefined);
export const sensitiveRule=(r:FirewallRule|null|undefined)=>hasAnnotations(r)||hasProfile(r);
export const sameProfile=(a:FirewallRule|ProfileBinding,b:FirewallRule|ProfileBinding)=>a.applicationProfile===b.applicationProfile&&a.profileDefinitionSha256===b.profileDefinitionSha256&&a.profileSourceSha256===b.profileSourceSha256;
const profileDigest=(v:unknown)=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
export const profileReview=(p:LifecycleReview)=>hasProfile(p.selectedRule)||hasProfile(p.resultRule);
export function profileProofMatches(r:FirewallRule|ProfileBinding,proof:ProfileProof|null,cap:RuleCapabilities|undefined):boolean{
 return !!proof&&cap?.applicationProfileSelectors?.available===true&&proof.catalogSha256===cap.applicationProfileSelectors.catalogSha256&&proof.bindings.some(b=>sameProfile(r,b)&&r.protocol===b.protocol&&r.portStart===b.portStart&&r.portEnd===b.portEnd&&!proof.protectedPorts.includes(b.portStart));
}
export const exactProtected=(a:number[]|undefined,b:number[]|undefined)=>Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((n,i)=>n===b[i]);
export function profileInventoryBlocked(s:RuleSnapshot|null):boolean{const c=s?.ruleCapabilities?.applicationProfileSelectors;return !!s?.rules.some(r=>r.enabled&&(!r.rule&&!!c||hasProfile(r.rule)&&!c?.available));}
export const annotationFields=(r:FirewallRule)=>r.logMode!==undefined||r.comment!==undefined;
export const sameAnnotations=(a:FirewallRule,b:FirewallRule)=>(a.logMode??'none')===(b.logMode??'none')&&(a.comment??null)===(b.comment??null);
export function validComment(c:unknown):boolean{
 return c===null||typeof c==='string'&&c===c.trim()&&c===c.normalize('NFC')&&/^[\p{L}\p{N} .,_:()\-]+$/u.test(c)&&new TextEncoder().encode(c).length<=96&&!/^(in|out|log|log-all|comment|delete|insert|prepend|route|allow|deny|reject|limit|from|to|port|proto|on|app|any)$/iu.test(c);
}
export const annotationScope=(r:FirewallRule)=>!hasProfile(r)&&r.direction!=='route'&&(r.protocol==='tcp'||r.protocol==='udp');
export const validAnnotations=(r:FirewallRule)=>!annotationFields(r)||['none','log','log-all'].includes(r.logMode!)&&validComment(r.comment)&&(!hasAnnotations(r)||annotationScope(r)&&hasDestination(r));
export const ruleDirection=(r:FirewallRule)=>r.direction??'in';
export const ruleInterface=(r:FirewallRule)=>r.interface??null;
export const validInterface=(v:unknown):v is string=>typeof v==='string'&&v!=='lo'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/.test(v);
export const sameScope=(a:FirewallRule,b:FirewallRule)=>a.direction===b.direction&&a.interface===b.interface&&a.inputInterface===b.inputInterface&&a.outputInterface===b.outputInterface;
export const routeLinks=(r:FirewallRule)=>[r.inputInterface,r.outputInterface].filter(validRouteLink);
export const validRouteLink=(v:unknown):v is string=>validInterface(v)&&v!=='all'&&v!=='default';
export const routeFamily=(cap:RuleCapabilities|undefined,f:number)=>cap?.routeSelectors?.families.find(x=>x.family===f&&x.available);
export const routeReady=(r:FirewallRule,cap:RuleCapabilities|undefined)=>cap?.routeSelectors?.available===true&&routeLinks(r).length===2&&routeLinks(r).every(n=>routeFamily(cap,r.family)?.eligibleInterfaces.some(i=>i.name===n));
// Parse only ordinary decimal IPv4 / hexadecimal IPv6 with optional CIDR; no DNS,
// scoped addresses, ambiguous IPv4 or hostname. Compare exact network bits, not labels.
function network(text:string,f:number):[bigint,number]|null{
 const [address,prefix,...extra]=text.split('/'),bits=f===4?32:128,n=prefix===undefined?bits:Number(prefix);
 if(extra.length||prefix!==undefined&&!/^\d{1,3}$/.test(prefix)||n<0||n>bits)return null;
 try{
  let h:string[];
  if(f===4){h=address.split('.');if(h.length!==4||h.some(x=>! /^(0|[1-9]\d{0,2})$/.test(x)||Number(x)>255))return null;}
  else{if(!/^[a-f0-9:]+$/i.test(address))return null;const normalized=new URL('http://['+address+']/').hostname.slice(1,-1),parts=normalized.split('::');h=parts[0]?parts[0].split(':'):[];if(parts.length===2){const tail=parts[1]?parts[1].split(':'):[];h.push(...Array(8-h.length-tail.length).fill('0'),...tail);}if(h.length!==8)return null;}
  const width=f===4?8n:16n,raw=h.reduce((v,x)=>(v<<width)|BigInt(f===4?x:'0x'+x),0n);
  return [raw>>BigInt(bits-n),n];
 }catch{return null;}
}
export function routeNetworks(r:FirewallRule):boolean{
 const a=network(r.source,r.family),b=network(r.destination,r.family);if(!a?.[1]||!b?.[1])return false;
 return a[1]<=b[1]?a[0]!==b[0]>>BigInt(b[1]-a[1]):b[0]!==a[0]>>BigInt(a[1]-b[1]);
}
export function sameRouteNetworks(a:FirewallRule,b:FirewallRule):boolean{
 return (['source','destination'] as const).every(k=>{const x=network(a[k],a.family),y=network(b[k],b.family);return !!x&&!!y&&x[0]===y[0]&&x[1]===y[1];});
}
export const qualifiedVersion='0.36.2-6';
export const jammyVersion='0.36.1-4ubuntu0.1';
export type QualifiedUfwVersion=typeof qualifiedVersion|typeof jammyVersion;
export const isQualifiedUfwVersion=(v:unknown):v is QualifiedUfwVersion=>v===qualifiedVersion||v===jammyVersion;
export const expectedQualifiedUfwVersion=(v:unknown)=>isQualifiedUfwVersion(v)?v:qualifiedVersion;
export const ipv4Only=(p:NativeProtocol)=>p==='ipv6'||p==='igmp';
export const portless=(p:NativeProtocol)=>p!=='tcp'&&p!=='udp'&&p!=='any';
export const selector=(p:NativeProtocol):Selector=>portless(p)?'portless':p==='any'?'destination-single-tcp-udp':'destination-single-or-range';
const acceptsFamily=(p:NativeProtocol,f:number)=>f===4||f===6&&!ipv4Only(p);
const legacyProtocols:ProtocolCapability[]=[{protocol:'tcp',families:[4,6],selector:'destination-single-or-range',available:true},{protocol:'udp',families:[4,6],selector:'destination-single-or-range',available:true}];
export function protocolOptions(cap:RuleCapabilities|undefined,f:number):ProtocolCapability[]{
  return (cap?.protocols??legacyProtocols).filter(p=>p.available&&p.families.includes(f));
}
export function editableRule(r:unknown,cap:RuleCapabilities|undefined):r is FirewallRule{
  return validNormalizedRule(r)&&(!hasProfile(r)||cap?.applicationProfileSelectors?.available===true)&&(!hasAnnotations(r)||cap?.annotationSelectors?.available===true)&&protocolOptions(cap,r.family).some(p=>p.protocol===r.protocol)&&hasDestination(r)&&(!hasPortSets(r)||cap?.portSelectors?.available===true)&&
  (r.direction!=='route'||routeReady(r,cap))&&(!r.direction||cap?.directionSelectors?.available===true)&&(!r.interface||cap?.directionSelectors?.interfaceAvailable===true&&cap.directionSelectors.interfaces.some(i=>i.name===r.interface));
}
export interface RuleRow {
  position:number|null; logicalPosition?:number; identity:string; family:'ipv4'|'ipv6'|'unknown';
  action:'allow'|'deny'|'reject'|null; protocol:NativeProtocol|null;direction?:RuleDirection|null;interface?:string|null;inputInterface?:string|null;outputInterface?:string|null;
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
export const hasDestination=(r:FirewallRule)=>r.direction==='out'||r.direction==='route'?!!r.sourcePorts?.length&&!!r.destinationPorts?.length:portless(r.protocol)||(hasPortSets(r)?!!r.destinationPorts?.length:r.portStart!==null);
export function samePortSelectors(a:FirewallRule,b:FirewallRule):boolean{
  return a.portStart===b.portStart&&a.portEnd===b.portEnd&&selectorText(a.sourcePorts??[])===selectorText(b.sourcePorts??[])&&selectorText(a.destinationPorts??[])===selectorText(b.destinationPorts??[]);
}
export function validNormalizedRule(v:unknown):v is FirewallRule{
  if(!v||typeof v!=='object')return false;
  const r=v as FirewallRule;
  if(hasProfile(r)&&!(Object.keys(r).length===10&&typeof r.applicationProfile==='string'&&/^[A-Za-z0-9][A-Za-z0-9 _.+\-]{0,63}$/.test(r.applicationProfile)&&r.applicationProfile===r.applicationProfile.trim()&&!/^(all|any|allow|deny|reject|limit|in|out|route|proto|from|to|app|port|on|log|log-all|comment|delete|insert|prepend|default|info|list|update|[0-9]+)$/i.test(r.applicationProfile)&&profileDigest(r.profileDefinitionSha256)&&profileDigest(r.profileSourceSha256)&&!annotationFields(r)&&!hasPortSets(r)&&r.direction===undefined&&r.interface===undefined&&r.inputInterface===undefined&&r.outputInterface===undefined&&['tcp','udp'].includes(r.protocol)&&port(r.portStart)&&r.portStart===r.portEnd&&typeof r.source==='string'&&typeof r.destination==='string'&&!!network(r.source,r.family)?.[1]&&!!network(r.destination,r.family)?.[1]))return false;
  const routed=r.direction==='route';
  if(routed?!(r.interface===null&&validRouteLink(r.inputInterface)&&validRouteLink(r.outputInterface)&&r.inputInterface!==r.outputInterface&&hasPortSets(r)&&hasDestination(r)):r.inputInterface!==undefined||r.outputInterface!==undefined)return false;
  return validAnnotations(r)&&(routed||(r.direction===undefined&&r.interface===undefined)||((r.direction==='in'||r.direction==='out')&&(r.interface===null||validInterface(r.interface))&&(r.direction==='out'||r.interface!==null)))&&nativeProtocols.includes(r.protocol)&&acceptsFamily(r.protocol,r.family)&&['allow','deny','reject'].includes(r.action)&&typeof r.source==='string'&&!!r.source&&r.source.length<=64&&typeof r.destination==='string'&&!!r.destination&&r.destination.length<=64&&(!routed||routeNetworks(r))&&
   (hasPortSets(r)?(r.protocol==='tcp'||r.protocol==='udp')&&r.portStart===null&&r.portEnd===null&&validPortSet(r.sourcePorts)&&validPortSet(r.destinationPorts)&&(r.sourcePorts.length>0||r.destinationPorts.length>1):
   r.portStart===null&&r.portEnd===null||!portless(r.protocol)&&port(r.portStart)&&port(r.portEnd)&&r.portStart<=r.portEnd&&(r.protocol!=='any'||r.portStart===r.portEnd));
}
export function rowActionAllowed(r:RuleRow,op:RowOperation,toggleSupported:boolean):boolean{
  if(!r.manageable||r.protected||!r.rule||!hasDestination(r.rule))return false;
  if(op==='rule-enable'||op==='rule-discard')return toggleSupported&&!r.enabled;
  if(op==='rule-disable')return toggleSupported&&r.enabled;
  return r.enabled;
}
export function ruleNumber(r:RuleRow):number|null{return r.logicalPosition??r.position;}
export interface DesiredTransition {before:'active'|'disabled'|'absent';after:'active'|'disabled'|'absent'}
export interface LifecycleReview {operation?:string;selectedRule?:FirewallRule|null;resultRule?:FirewallRule|null;logicalPosition?:number|null;desiredTransition?:DesiredTransition;interfaceBindings?:Record<string,number>;routeBindings?:RouteBinding[];protectedPorts?:number[]}
export const isLifecycle=(op:string|undefined):boolean=>op==='rule-disable'||op==='rule-enable'||op==='rule-discard'||op==='delete';
export function sameRule(a:FirewallRule|undefined|null,b:FirewallRule|undefined|null):boolean{return validNormalizedRule(a)&&validNormalizedRule(b)&&a.family===b.family&&a.action===b.action&&a.protocol===b.protocol&&a.source===b.source&&a.destination===b.destination&&samePortSelectors(a,b)&&sameScope(a,b)&&sameAnnotations(a,b)&&sameProfile(a,b);}
export function validBindings(p:LifecycleReview):boolean{
  const rules=[p.selectedRule,p.resultRule];
  const names=[...new Set(rules.flatMap(r=>r?.direction==='route'?routeLinks(r):[r?.interface].filter(validInterface)))];
  const b=p.interfaceBindings;
  if(!validRouteBindings(p))return false;
  if(b===undefined)return !names.length;
  return !!b&&typeof b==='object'&&!Array.isArray(b)&&Object.keys(b).length===names.length&&names.every(n=>Object.hasOwn(b,n)&&Number.isSafeInteger(b[n])&&b[n]>0);
}
function validRouteBindings(p:LifecycleReview):boolean{
 const pairs=[...new Set([p.selectedRule,p.resultRule].filter(r=>r?.direction==='route').map(r=>[r!.family,r!.inputInterface,r!.outputInterface].join('\0')))].sort();
 const b=p.routeBindings;if(b===undefined)return !pairs.length;
 return Array.isArray(b)&&b.length===pairs.length&&b.every((v,i)=>v&&(v.family===4||v.family===6)&&Object.keys(v).length===5&&[v.family,v.inputInterface,v.outputInterface].join('\0')===pairs[i]&&v.forwarding===true&&typeof v.reloadPolicyDigest==='string'&&/^[a-f0-9]{64}$/.test(v.reloadPolicyDigest)&&v.reloadPolicyDigest===b[0].reloadPolicyDigest);
}
// Compare exact ordered bindings structurally, never derive trust from UI text.
export const bindingKey=(p:LifecycleReview)=>JSON.stringify([Object.entries(p.interfaceBindings??{}),(p.routeBindings??[]).map(b=>[b.family,b.inputInterface,b.outputInterface,b.reloadPolicyDigest])]);
export function validLifecycle(p:LifecycleReview):boolean{
  if(!validBindings(p))return false;
  for(const r of [p.selectedRule,p.resultRule])if(r){
    const scoped=r.direction==='out'||r.direction==='route';
    if(hasProfile(r)&&(!Array.isArray(p.protectedPorts)||!p.protectedPorts.includes(22)||!p.protectedPorts.includes(5443)||p.protectedPorts.some((n,i)=>!port(n)||i>0&&n<=p.protectedPorts![i-1])))return false;
    if(!validAnnotations(r)||((scoped||sensitiveRule(r))&&(!validNormalizedRule(r)||!hasDestination(r)||!Array.isArray(p.protectedPorts)||!p.protectedPorts.length||p.protectedPorts.some(n=>!port(n)||[...(scoped?r.sourcePorts!:[]),...(r.destinationPorts??[[r.portStart!,r.portEnd!]])].some(([a,b])=>n>=a&&n<=b)))))return false;
  }
  if(p.operation==='create'||p.operation==='update'){
    const r=p.resultRule,s=p.selectedRule,t=p.desiredTransition,n=p.logicalPosition;
    return validNormalizedRule(r)&&hasDestination(r)&&(!p.routeBindings?.length&&!sensitiveRule(r)&&!sensitiveRule(s)||!!t&&t.after==='active'&&Number.isInteger(n)&&n!>0&&n!<=256&&(p.operation==='create'?s===null&&t.before==='absent':validNormalizedRule(s)&&s.family===r.family&&!sameRule(s,r)&&(!hasProfile(s)||hasProfile(r))&&t.before==='active'));
  }
  if(!isLifecycle(p.operation))return !p.routeBindings?.length&&!sensitiveRule(p.selectedRule)&&!sensitiveRule(p.resultRule);
  const r=p.selectedRule,t=p.desiredTransition,n=p.logicalPosition;
  return validNormalizedRule(r)&&hasDestination(r)&&typeof n==='number'&&Number.isInteger(n)&&n>=1&&n<=256&&!!t&&
    (p.operation==='delete'?t.before==='active'&&t.after==='absent':p.operation==='rule-disable'?t.before==='active'&&t.after==='disabled':t.before==='disabled'&&t.after===(p.operation==='rule-enable'?'active':'absent'))&&
    (p.operation==='rule-enable'?sameRule(r,p.resultRule):p.resultRule===null);
}
