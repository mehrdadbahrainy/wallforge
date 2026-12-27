export interface FirewallRule {
  family: 4 | 6; action: 'allow' | 'deny' | 'reject'; protocol: 'tcp' | 'udp';
  source: string; destination: string; portStart: number; portEnd: number;
}
export interface RuleRow {
  position:number|null; logicalPosition?:number; identity:string; family:'ipv4'|'ipv6'|'unknown';
  action:'allow'|'deny'|'reject'|null; protocol:'tcp'|'udp'|'any'|null;
  source:string|null;destination:string|null;sourcePort:string|null;destinationPort:string|null;
  enabled:boolean;manageable:boolean;protected:boolean;reason:string|null;raw:string|null;rule:FirewallRule|null;
}
export interface RuleSnapshot {snapshot:string;rules:RuleRow[];toggleSupported:boolean;}
export type RowOperation='update'|'delete'|'rule-enable'|'rule-disable'|'rule-discard';
const text=(value:unknown,max=512):value is string|null=>value===null||(typeof value==='string'&&value.length<=max);
const digest=(value:unknown):value is string=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const port=(value:unknown):value is number=>typeof value==='number'&&Number.isInteger(value)&&value>=1&&value<=65535;
export function validNormalizedRule(v:unknown):v is FirewallRule{
  if(!v||typeof v!=='object')return false;
  const r=v as FirewallRule;
  return (r.family===4||r.family===6)&&['allow','deny','reject'].includes(r.action)&&['tcp','udp'].includes(r.protocol)&&typeof r.source==='string'&&r.source.length<=64&&typeof r.destination==='string'&&r.destination.length<=64&&port(r.portStart)&&port(r.portEnd)&&r.portStart<=r.portEnd;
}
export function validRuleSnapshot(value:unknown):value is RuleSnapshot{
  if(!value||typeof value!=='object')return false;
  const s=value as RuleSnapshot;
  if(!digest(s.snapshot)||typeof s.toggleSupported!=='boolean'||!Array.isArray(s.rules)||s.rules.length>256)return false;
  const seen=new Set<string>(),positions=new Set<number>();let logical=0;
  for(const r of s.rules){
    logical++;
    if(!r||(r.enabled?typeof r.position!=='number'||!Number.isInteger(r.position)||r.position<1||r.position>256||positions.has(r.position):r.position!==null||!s.toggleSupported)||(s.toggleSupported?r.logicalPosition!==logical:r.logicalPosition!==undefined&&r.logicalPosition!==logical)||!digest(r.identity)||seen.has(r.identity)||!['ipv4','ipv6','unknown'].includes(r.family)||![null,'allow','deny','reject'].includes(r.action)||![null,'tcp','udp','any'].includes(r.protocol)||!text(r.source,128)||!text(r.destination,128)||!text(r.sourcePort,64)||!text(r.destinationPort,64)||typeof r.enabled!=='boolean'||typeof r.manageable!=='boolean'||typeof r.protected!=='boolean'||!text(r.reason)||!text(r.raw))return false;
    if(r.rule!==null&&!validNormalizedRule(r.rule))return false;
    if(r.manageable&&!r.protected&&(!r.rule||r.family!==(r.rule.family===4?'ipv4':'ipv6')||r.action!==r.rule.action||r.protocol!==r.rule.protocol||r.source!==r.rule.source||r.destination!==r.rule.destination))return false;
    if(r.enabled){if(r.position!==positions.size+1)return false;positions.add(r.position);}else if(!r.rule||!r.manageable)return false;seen.add(r.identity);
  }
  return true;
}
export function rowActionAllowed(r:RuleRow,op:RowOperation,toggleSupported:boolean):boolean{
  if(!r.manageable||r.protected||!r.rule)return false;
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
  if(!isLifecycle(p.operation))return true;
  const r=p.selectedRule,t=p.desiredTransition,n=p.logicalPosition;
  return validNormalizedRule(r)&&typeof n==='number'&&Number.isInteger(n)&&n>=1&&n<=256&&!!t&&
    (p.operation==='delete'?t.before==='active'&&t.after==='absent':p.operation==='rule-disable'?t.before==='active'&&t.after==='disabled':t.before==='disabled'&&t.after===(p.operation==='rule-enable'?'active':'absent'))&&
    (p.operation==='rule-enable'?sameRule(r,p.resultRule):p.resultRule===null);
}
