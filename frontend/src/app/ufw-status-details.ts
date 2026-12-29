import {QualifiedUfwVersion,isQualifiedUfwVersion} from './ufw-qualified-versions';
export type Policy='allow'|'deny'|'reject';
export type Status='active'|'inactive'|'unknown';
export interface Configuration {enabled:boolean;ipv6:boolean;logging:'off'|'low'|'medium'|'high'|'full';incoming:Policy;outgoing:Policy;routed:Policy;application:Policy|'skip';manageBuiltins:boolean}
export const statusIssues={
 'unqualified-ufw-version':'Installed UFW version is not qualified.',
 'ufw-version-unavailable':'Installed UFW version could not be verified.',
 'configuration-unavailable':'Trusted configuration is unavailable or unsupported.',
 'configuration-or-version-changed':'Configuration or package version changed during the read.',
 'managed-status-unavailable':'Managed chain presence could not be observed.',
 'pending-change-observation-deferred':'Pending change: managed status observation deferred to protect independent rollback.'
} as const;
type Issue=keyof typeof statusIssues;
export interface StatusDetails {readOnly:true;manageable:false;observedUfwVersion:QualifiedUfwVersion|null;configuration:Configuration|null;configurationStatus:'known'|'unavailable';observedManagedStatus:Status;agreement:'matches'|'mismatch'|'unknown';effectivePolicy:'not-inspected';observationSource:'ufw-status-numbered-chain-presence';issues:Issue[]}
function exact(v:unknown,keys:string[]):v is Record<string,unknown>{return !!v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));}
function choice<T>(v:unknown,allowed:T[]):v is T{return allowed.includes(v as T);}
function validConfiguration(v:unknown):v is Configuration{
 return exact(v,['enabled','ipv6','logging','incoming','outgoing','routed','application','manageBuiltins'])&&typeof v['enabled']==='boolean'&&typeof v['ipv6']==='boolean'&&typeof v['manageBuiltins']==='boolean'&&choice(v['logging'],['off','low','medium','high','full'])&&[v['incoming'],v['outgoing'],v['routed']].every(x=>choice(x,['allow','deny','reject']))&&choice(v['application'],['allow','deny','reject','skip']);
}
export function validStatusDetails(v:unknown):v is StatusDetails{
 if(!exact(v,['readOnly','manageable','observedUfwVersion','configuration','configurationStatus','observedManagedStatus','agreement','effectivePolicy','observationSource','issues'])||v['readOnly']!==true||v['manageable']!==false||v['effectivePolicy']!=='not-inspected'||v['observationSource']!=='ufw-status-numbered-chain-presence'||!Array.isArray(v['issues'])||v['issues'].length>1||v['issues'].some(x=>typeof x!=='string'||!Object.hasOwn(statusIssues,x)))return false;
 const issue=v['issues'][0];
 if(v['configurationStatus']==='unavailable'){
  if(v['configuration']!==null||v['observedManagedStatus']!=='unknown'||v['agreement']!=='unknown')return false;
  return issue==='configuration-unavailable'?isQualifiedUfwVersion(v['observedUfwVersion']):choice(issue,['unqualified-ufw-version','ufw-version-unavailable','configuration-or-version-changed'])&&v['observedUfwVersion']===null;
 }
 if(v['configurationStatus']!=='known'||!isQualifiedUfwVersion(v['observedUfwVersion'])||!validConfiguration(v['configuration']))return false;
 if(v['observedManagedStatus']==='unknown')return v['agreement']==='unknown'&&choice(issue,['managed-status-unavailable','pending-change-observation-deferred']);
 return choice(v['observedManagedStatus'],['active','inactive'])&&v['issues'].length===0&&v['agreement']===((v['observedManagedStatus']==='active')===v['configuration'].enabled?'matches':'mismatch');
}
export function parseStatusDetails(raw:unknown):StatusDetails|null{
 if(typeof raw!=='string'||raw.length>2048||new TextEncoder().encode(raw).length>2048)return null;
 try{const value:unknown=JSON.parse(raw);return validStatusDetails(value)?value:null;}catch{return null;}
}
