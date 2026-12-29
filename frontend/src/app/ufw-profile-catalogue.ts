// A1 catalogue data is read-only and local to the current authenticated view.
// No path/query/mutation API, no inference from numbered rules or profile names.
import {validPortSet, selectorText, PortInterval} from './firewall-rules-view';
import {expectedQualifiedUfwVersion} from './ufw-qualified-versions';
export interface ProfileComponent {protocol:'tcp'|'udp';ports:PortInterval[];implicitProtocol:boolean;}
export interface ProfileRow {name:string;title:string|null;description:string|null;declaredPorts:string|null;numericExpansion:ProfileComponent[]|null;sourceFile:string;sourceSha256:string;definitionSha256:string;reasons:string[];available:boolean;readOnly:true;manageable:false;activeRuleStatus:'not-inspected';}
export interface ProfileCatalogue {readOnly:true;manageable:false;qualifiedUfwVersion:string;observedUfwVersion:string|null;available:boolean;catalogSha256:string|null;serviceSourceSha256:string|null;protectedPorts:number[];items:ProfileRow[];issues:string[];}
export const profileReasonLabels:Record<string,string>={
 'unsupported-filename':'Unsupported source filename',
 'catalogue-size-limit':'Catalogue exceeds trusted read limit',
 'untrusted-or-unreadable-file':'Untrusted or unreadable source file',
 'service-nss-unqualified':'Local service lookup not qualified (only services: files is supported; db files/default/mixed sources are unverified)',
 'service-source-unavailable':'Trusted local service-name source unavailable',
 'service-lookup-unqualified':'Local service-name lookup unverified',
 'management-protection-unqualified':'SSH/management port protection could not be verified',
 'unqualified-ufw-version':'Installed UFW version is not qualified',
 'catalogue-unavailable':'Trusted profile catalogue unavailable',
 'catalogue-unavailable-or-changed':'Catalogue unavailable or changed during read',
 'malformed-file':'Malformed profile file',
 'unverified-profile-name':'Unverified profile name',
 'catalogue-unqualified':'Catalogue verification unavailable',
 'unsupported-port-syntax':'Unsupported port syntax',
 'too-many-components':'Too many port components',
 'broad-ports':'Broad or unbounded port selector',
 'unsupported-protocol':'Unsupported protocol',
 'named-or-unsupported-port':'Named service or opaque port selector',
 'implicit-protocol-multiport':'Implicit multiport protocol unsupported',
 'implicit-protocol':'Implicit protocol (TCP and UDP)',
 'invalid-or-overlapping-ports':'Invalid or overlapping port intervals',
 'noncanonical-ports':'Noncanonical port selector',
 'duplicate-or-overlapping-components':'Duplicate or overlapping components',
 'protected-port':'Contains SSH/management port',
 'inherited-defaults':'Inherited DEFAULT fields',
 'unsupported-profile-fields':'Unsupported profile fields',
 'unverified-profile-text':'Unverified title or description',
 'named-service-collision':'Known local service-name collision',
 'duplicate-profile-name':'Duplicate installed profile name',
 'ambiguous-profile-case':'Ambiguous profile name casing'
};
const globalIssues=new Set(['unsupported-filename','catalogue-size-limit','untrusted-or-unreadable-file','service-nss-unqualified','service-source-unavailable','management-protection-unqualified','unqualified-ufw-version','catalogue-unavailable','catalogue-unavailable-or-changed','malformed-file','unverified-profile-name']);
const reserved=/^(all|any|allow|deny|reject|limit|in|out|route|proto|from|to|app|port|on|log|log-all|comment|delete|insert|prepend|default|info|list|update|[0-9]+)$/i;
const digest=(v:unknown):v is string=>typeof v==='string'&&v.length===64&&/^[a-f0-9]{64}$/.test(v);
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const fields=(v:object,ks:string[])=>Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const port=(v:unknown):v is number=>typeof v==='number'&&Number.isInteger(v)&&v>=1&&v<=65535;
const text=(v:unknown,limit:number)=>v===null||typeof v==='string'&&!!v&&v===v.trim()&&!/\p{C}/u.test(v)&&new TextEncoder().encode(v).length<=limit;
const codes=(v:unknown,global=false):v is string[]=>Array.isArray(v)&&v.length<=Object.keys(profileReasonLabels).length&&new Set(v).size===v.length&&v.every(x=>typeof x==='string'&&Object.hasOwn(profileReasonLabels,x)&&(!global||globalIssues.has(x)));
const nameOk=(v:unknown):v is string=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9 _.+\-]{0,63}$/.test(v)&&v===v.trim()&&!reserved.test(v);
const fileOk=(v:unknown):v is string=>typeof v==='string'&&v===v.trim()&&/^[A-Za-z0-9][A-Za-z0-9_.+\-]{0,127}$/.test(v)&&!/(?:\.dpkg-(?:new|old|dist)|\.rpm(?:new|save))$/.test(v);
const declaredOk=(v:unknown):v is string=>typeof v==='string'&&v===v.trim()&&/^[A-Za-z0-9_.,:|/+\-]{1,256}$/.test(v);
// Validate correspondence, not qualification: a bounded noncanonical or
// implicit expansion may be displayed as unavailable. Never expand names.
function expectedExpansion(declared:string|null):ProfileComponent[]|null {
 if(!declared)return null;const components=declared.split('|');if(components.length>16)return null;
 const result:ProfileComponent[]=[];
 for(const component of components){
  const [values,proto,...extra]=component.split('/');
  if(extra.length||proto!==undefined&&proto!=='tcp'&&proto!=='udp'||!/^\d+(?::\d+)?(?:,\d+(?::\d+)?)*$/.test(values)||proto===undefined&&/[:,]/.test(values))return null;
  const intervals=values.split(',').map(p=>{const [a,b=a]=p.split(':');return [Number(a),Number(b)] as PortInterval;}).sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
  if(!intervals.length||!validPortSet(intervals))return null;
  for(const protocol of proto===undefined?['tcp','udp'] as const:[proto])result.push({protocol:protocol as 'tcp'|'udp',ports:intervals,implicitProtocol:proto===undefined});
 }
 return result;
}
function expansionMatches(actual:unknown,expected:ProfileComponent[]|null):actual is ProfileComponent[]|null {
 if(expected===null)return actual===null;
 return Array.isArray(actual)&&actual.length===expected.length&&actual.length<=32&&actual.every((v,i)=>object(v)&&fields(v,['protocol','ports','implicitProtocol'])&&v['protocol']===expected[i].protocol&&v['implicitProtocol']===expected[i].implicitProtocol&&validPortSet(v['ports'])&&selectorText(v['ports'])===selectorText(expected[i].ports));
}
// The authoritative list is sorted; avoid quadratic scanning on a bounded
// but unusually large protected-port response.
function includesPort(ports:number[],a:number,b:number):boolean{
 let low=0,high=ports.length;
 while(low<high){const mid=(low+high)>>>1;if(ports[mid]<a)low=mid+1;else high=mid;}
 return ports[low]!==undefined&&ports[low]<=b;
}
export type ProfileMode='native'|'docker-writable-lab';
export function validProfileCatalogue(value:unknown,mode:ProfileMode='native'):value is ProfileCatalogue {
 if(!object(value)||!fields(value,['readOnly','manageable','qualifiedUfwVersion','observedUfwVersion','available','catalogSha256','serviceSourceSha256','protectedPorts','items','issues']))return false;
 const c=value as unknown as ProfileCatalogue;
 if(c.readOnly!==true||c.manageable!==false||c.qualifiedUfwVersion!==expectedQualifiedUfwVersion(c.observedUfwVersion)||!(c.observedUfwVersion===null||text(c.observedUfwVersion,128))||typeof c.available!=='boolean'||!codes(c.issues,true)||c.available!==!c.issues.length||!(c.serviceSourceSha256===null||digest(c.serviceSourceSha256))||(c.available?c.observedUfwVersion!==c.qualifiedUfwVersion||!digest(c.catalogSha256)||!digest(c.serviceSourceSha256):c.catalogSha256!==null)||!Array.isArray(c.protectedPorts)||c.protectedPorts.length>65535||c.protectedPorts.some((p,i)=>!port(p)||i>0&&p<=c.protectedPorts[i-1])||(c.available||c.protectedPorts.length>0)&&(!c.protectedPorts.includes(22)||!c.protectedPorts.includes(5443)||mode==='docker-writable-lab'&&!c.protectedPorts.includes(5444))||c.issues.some(x=>x==='service-nss-unqualified'||x==='service-source-unavailable')&&c.serviceSourceSha256!==null||c.issues.includes('management-protection-unqualified')&&c.protectedPorts.length>0||!Array.isArray(c.items)||c.items.length>128||c.observedUfwVersion!==c.qualifiedUfwVersion&&c.items.length)return false;
 const ids=new Set<string>(),groups=new Map<string,ProfileRow[]>(),sources=new Map<string,string>();
 for(const r of c.items){
  if(!object(r)||!fields(r,['name','title','description','declaredPorts','numericExpansion','sourceFile','sourceSha256','definitionSha256','reasons','available','readOnly','manageable','activeRuleStatus'])||!nameOk(r.name)||!fileOk(r.sourceFile)||!digest(r.sourceSha256)||!digest(r.definitionSha256)||!text(r.title,128)||!text(r.description,512)||!(r.declaredPorts===null||declaredOk(r.declaredPorts))||!codes(r.reasons)||r.readOnly!==true||r.manageable!==false||r.activeRuleStatus!=='not-inspected'||typeof r.available!=='boolean'||r.available!==(c.available&&!r.reasons.length)||!c.available&&!r.reasons.includes('catalogue-unqualified')||r.reasons.includes('service-lookup-unqualified')!==(c.serviceSourceSha256===null)||r.reasons.includes('management-protection-unqualified')!==(c.protectedPorts.length===0)||ids.has(r.name+'\0'+r.sourceFile))return false;
  const expected=expectedExpansion(r.declaredPorts);
  if(!expansionMatches(r.numericExpansion,expected))return false;
  const protectedPort=!!r.numericExpansion?.some(x=>x.ports.some(([a,b])=>includesPort(c.protectedPorts,a,b)));
  if(protectedPort!==r.reasons.includes('protected-port')||r.available&&(!r.title||!r.description||!r.numericExpansion||r.numericExpansion.some(x=>x.implicitProtocol)||r.declaredPorts!==r.numericExpansion.map(x=>selectorText(x.ports)+'/'+x.protocol).join('|')))return false;
  if(r.available&&r.numericExpansion!.some((x,i)=>r.numericExpansion!.slice(0,i).some(y=>y.protocol===x.protocol&&x.ports.some(([a,b])=>y.ports.some(([u,v])=>a<=v&&u<=b)))))return false;
  if(sources.has(r.sourceFile)&&sources.get(r.sourceFile)!==r.sourceSha256)return false;
  sources.set(r.sourceFile,r.sourceSha256);ids.add(r.name+'\0'+r.sourceFile);const key=r.name.toLowerCase(),group=groups.get(key)??[];group.push(r);groups.set(key,group);
 }
 for(const group of groups.values())if(group.length>1){
  const reason=new Set(group.map(r=>r.name)).size===1?'duplicate-profile-name':'ambiguous-profile-case';
  if(group.some(r=>r.available||!r.reasons.includes(reason)))return false;
 }
 return true;
}
export function parseProfileResponse(raw:string,mode:ProfileMode='native'):ProfileCatalogue|null{
 if(typeof raw!=='string'||raw.length>400000||new TextEncoder().encode(raw).length>400000)return null;
 try{const parsed:unknown=JSON.parse(raw);return validProfileCatalogue(parsed,mode)?parsed:null;}catch{return null;}
}
