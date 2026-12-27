import { PortInterval, validPortSet } from './firewall-rules-view';
export interface ParsedSelector{ports:PortInterval[]|null;units:number;error:string;}
export function parsePortSelector(text:string,optional:boolean):ParsedSelector{
 const invalid=(error:string,units=0):ParsedSelector=>({ports:null,units,error});
 if(text.length>180)return invalid('Port selector is too long.');
 if(!text.trim())return optional?{ports:[],units:0,error:''}:invalid('At least one destination port is required.');
 const parts=text.split(',');if(parts.length>15)return invalid('At most 15 units per selector.');
 const ports:PortInterval[]=[];let units=0;
 for(const part of parts){const m=/^([0-9]{1,5})(?:[:-]([0-9]{1,5}))?$/.exec(part.trim());
   if(!m)return invalid('Use numeric ports or ranges, separated by commas.');
   const a=Number(m[1]),b=Number(m[2]??m[1]);if(a<1||b>65535||a>b)return invalid('Ports must be 1–65535, with range start no greater than end.');
   units+=a===b?1:2;ports.push([a,b]);
 }
 if(units>15)return invalid('At most 15 units per selector; ranges count as two.',units);
 ports.sort((a,b)=>a[0]-b[0]);
 if(!validPortSet(ports))return invalid('Duplicate or overlapping port intervals are not allowed.',units);
 return {ports,units,error:''};
}
