/** Pure presentation of an already authorized systemd inventory. Never changes service actions. */
export interface ServiceUnit {unit:string;boot:string;load:string;active:string;sub:string;actions:string[];}
export type RuntimeGroup = 'active'|'inactive'|'failed'|'transitioning'|'unknown';
export type UnitSortKey = 'unit'|'load'|'active'|'boot';
export interface UnitSort {key:UnitSortKey;direction:'ascending'|'descending';}
export const defaultUnitSort:UnitSort = {key:'unit',direction:'ascending'};
const runtimeOrder:RuntimeGroup[]=['active','inactive','failed','transitioning','unknown'];

export function displayState(value:string|null|undefined):string {
  return typeof value==='string' && value.trim() ? value.trim() : 'unknown';
}
export function stateLabel(value:string|null|undefined):string {
  return displayState(value).toLowerCase();
}
export function runtimeGroup(active:string|null|undefined):RuntimeGroup {
  switch(stateLabel(active)){
    case 'active':return 'active';
    case 'inactive':return 'inactive';
    case 'failed':return 'failed';
    case 'activating':case 'deactivating':case 'reloading':case 'refreshing':return 'transitioning';
    default:return 'unknown';
  }
}
function compare(a:string,b:string):number {
  const x=a.toLowerCase(),y=b.toLowerCase();
  return x<y?-1:x>y?1:a<b?-1:a>b?1:0;
}
export function stateOptions(units:ServiceUnit[],key:'boot'|'load',selected:string):string[] {
  return [...new Set([...units.map(u=>stateLabel(u[key])),...(selected?[selected]:[])])].sort(compare);
}
export function unitView(units:ServiceUnit[],query:string,runtime:string,load:string,boot:string,sort:UnitSort):ServiceUnit[] {
  const q=query.trim().toLowerCase();
  return units.filter(u=>(!q||u.unit.toLowerCase().includes(q))&&(!runtime||runtimeGroup(u.active)===runtime)&&(!load||stateLabel(u.load)===load)&&(!boot||stateLabel(u.boot)===boot)).sort((a,b)=>{
    const main=sort.key==='unit'?compare(a.unit,b.unit):sort.key==='active'
      ? runtimeOrder.indexOf(runtimeGroup(a.active))-runtimeOrder.indexOf(runtimeGroup(b.active))||compare(stateLabel(a.active),stateLabel(b.active))||compare(stateLabel(a.sub),stateLabel(b.sub))
      : compare(stateLabel(a[sort.key]),stateLabel(b[sort.key]));
    return (sort.direction==='ascending'?main:-main)||compare(a.unit,b.unit);
  });
}
