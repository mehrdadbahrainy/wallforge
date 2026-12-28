// Read-only presentation only; mutation/identity/network/lifecycle validators remain eager.
import {LifecycleReview,FirewallRule,NativeProtocol,RuleRow,RuleDirection,ruleDirection,ruleInterface,validRouteLink,validInterface,hasPortSets,selectorText,portless,hasAnnotations,hasProfile} from './firewall-rules-view';
export const annotationDescription=(r:FirewallRule)=>'Logging: '+(r.logMode??'none')+' · Comment: '+(r.comment??'none');
export function protocolLabel(p:NativeProtocol|null):string{
  return p==='any'?'Any (TCP + UDP)':p==='ipv6'?'IPv6 encapsulation (IP protocol 41)':p?.toUpperCase()??'Unknown';
}
export function ruleDescription(r:FirewallRule):string{
  const ports=hasPortSets(r)?' · Source ports '+selectorText(r.sourcePorts??[])+' · Destination ports '+selectorText(r.destinationPorts??[]):portless(r.protocol)?' · No port selector':r.portStart===null?' · All ports':r.portStart===r.portEnd?' port '+r.portStart:' ports '+r.portStart+'-'+r.portEnd;
  return r.action+' '+(r.protocol==='any'&&r.portStart===null?'Any IP protocol':protocolLabel(r.protocol))+' IPv'+r.family+' '+r.source+' → '+r.destination+ports+(r.direction==='route'?' - FORWARD '+r.inputInterface+' -> '+r.outputInterface:r.direction?' · '+(r.direction==='out'?'Outgoing':'Incoming')+(r.interface?' on '+r.interface:' · Any interface'):'')+(hasAnnotations(r)?' · '+annotationDescription(r):'')+(hasProfile(r)?' · Native application profile '+r.applicationProfile+' · Definition '+r.profileDefinitionSha256+' · Source '+r.profileSourceSha256:'');
}
export function rowDirection(r:RuleRow):RuleDirection|null{return r.direction??(r.rule?ruleDirection(r.rule):null);}
export function rowInterface(r:RuleRow):string|null{return r.interface??(r.rule?ruleInterface(r.rule):null);}
export const rowLinks=(r:RuleRow)=>rowDirection(r)==='route'?[r.inputInterface,r.outputInterface].filter(validRouteLink):[rowInterface(r)].filter(validInterface);
export function filterRules(rows:RuleRow[],query:string,family:string,action:string,state:string,direction='',iface=''):RuleRow[]{
  const q=query.trim().toLocaleLowerCase();return rows.filter(r=>{
    const haystack=[r.logicalPosition,r.position,r.family,r.action,r.protocol,r.source,r.destination,r.sourcePort,r.destinationPort,rowDirection(r),...rowLinks(r),rowDirection(r)==='route'?'routed forward':rowDirection(r)==='out'?'outgoing':rowDirection(r)==='in'?'incoming':'unknown',r.rule?.logMode,r.rule?.comment,r.rule?.applicationProfile,r.reason,r.enabled?'enabled':'disabled',r.protected?'protected':'',r.manageable?'managed':'unmanaged'].join(' ').toLocaleLowerCase();
    return (!q||haystack.includes(q))&&(!family||r.family===family)&&(!action||r.action===action)&&(!direction||(rowDirection(r)??'unknown')===direction)&&(!iface||rowLinks(r).includes(iface)||!rowLinks(r).length&&iface===(rowDirection(r)?'*':'?'))&&(!state||(state==='protected'?r.protected:state==='unmanaged'?!r.manageable:state==='enabled'?r.enabled:!r.enabled));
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


export const bindingsText=(p:LifecycleReview)=>Object.entries(p.interfaceBindings??{}).map(([name,index])=>' · Interface '+name+' (#'+index+')').join('')+(p.routeBindings??[]).map(b=>' - IPv'+b.family+' FORWARD '+b.inputInterface+' -> '+b.outputInterface+' (policy '+b.reloadPolicyDigest+')').join('');
