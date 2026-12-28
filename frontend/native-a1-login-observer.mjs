// Test-only fixed endpoint bounded actual FetchBackend reader observer.
// Returns original fetch/read/cancel promises; no replay, clone, tee or extra read.
export const installLoginObserver=()=>{
 const catalogueTarget=location.origin+'/api/auth/login',records=[],matchedBodies=new WeakMap(),limit=2048;
 let count=0;
 function wrapReader(body,reader){
  const state=matchedBodies.get(body);if(!state)return;
  if(state.reader){state.fail('observer-error','multiple-readers');return;}
  state.reader=reader;
  const originalRead=reader.read,originalCancel=reader.cancel;
  try{
   Object.defineProperty(reader,'read',{configurable:true,writable:true,value:function(...args){
    let promise;try{promise=Reflect.apply(originalRead,this,args);}catch(error){if(this===reader)state.fail('read-rejection','read-threw');throw error;}
    if(this===reader)promise.then(value=>{try{state.consume(value);}catch{state.fail('observer-error','unreadable-chunk');}},()=>state.fail('read-rejection','read-rejected'));
    return promise;
   }});
   Object.defineProperty(reader,'cancel',{configurable:true,writable:true,value:function(...args){
    if(this===reader)state.cancel('reader-cancel');return Reflect.apply(originalCancel,this,args);
   }});
  }catch{state.fail('observer-error','reader-observation-unavailable');}
 }
 const original=window.fetch;
 window.fetch=function(...args){
  const promise=Reflect.apply(original,this,args);
  let target=null;try{if(typeof args[0]==='string'&&typeof (args[1]?.method??'GET')==='string'&&(args[1]?.method??'GET').toUpperCase()==='POST')target=new URL(args[0],location.href).href;}catch{}
  if(target!==catalogueTarget)return promise;
  count++;if(count>2)return promise;
  const record={event:'pending',status:null,classification:'pending',bytes:0,afterEofAbort:false,afterEofCancel:false,data:null};records.push(record);
  const signal=args[1]?.signal;let buffer=null,terminal=false;
  const finish=(event,classification)=>{if(terminal)return;terminal=true;record.event=event;record.classification=classification;buffer=null;if(signal instanceof AbortSignal&&event!=='eof')signal.removeEventListener('abort',onAbort);};
  const onAbort=()=>{if(record.event==='eof'){record.afterEofAbort=true;return;}finish('abort','original-signal-abort');};
  const state={reader:null,fail:finish,cancel:(kind)=>{if(record.event==='eof')record.afterEofCancel=true;else finish('cancel',kind);},consume:value=>{
   if(terminal)return;
   if(value.done){
    try{
     const raw=new TextDecoder('utf-8',{fatal:true}).decode(buffer?.subarray(0,record.bytes));
     if(record.status!==200){finish('eof','other-http');return;}
     try{const v=JSON.parse(raw);if(!v||typeof v!=='object'||typeof v.userName!=='string'||!['admin','viewer'].includes(v.role)||v.mode!=='native'&&v.mode!=='docker-writable-lab'&&v.mode!=='docker-lab'&&v.mode!=='restricted'||typeof v.instance!=='string'||!/^[0-9A-F]{32}$/.test(v.instance)){finish('eof','invalid-lease');return;}const issued=Date.parse(v.issuedAtUtc),expires=Date.parse(v.expiresAtUtc),absolute=Date.parse(v.absoluteExpiresAtUtc),now=Date.parse(v.serverTimeUtc);if(![v.issuedAtUtc,v.expiresAtUtc,v.absoluteExpiresAtUtc,v.serverTimeUtc].every(x=>typeof x==='string')||!(issued<=now&&now<expires&&expires<=absolute&&expires-now<=1200000&&absolute-issued===28800000)){finish('eof','invalid-lease');return;}record.data={userName:v.userName,role:v.role,mode:v.mode,instance:v.instance};finish('eof','typed-lease');}catch{finish('eof','invalid-json');}
    }catch{finish('eof','invalid-utf8');}return;
   }
   const chunk=value.value;
   if(!(chunk instanceof Uint8Array)){finish('observer-error','unreadable-chunk');return;}
   if(chunk.byteLength>limit-record.bytes){finish('oversize','response-byte-limit');return;}
   if(buffer===null)buffer=new Uint8Array(limit);
   buffer.set(chunk,record.bytes);record.bytes+=chunk.byteLength;
  }};
  if(!(signal instanceof AbortSignal))finish('observer-error','missing-original-signal');
  else{signal.addEventListener('abort',onAbort,{once:true});if(signal.aborted)onAbort();}
  promise.then(response=>{
   try{
    if(terminal)return;record.status=response.status;
    if(response.url!==target){finish('observer-error','unexpected-response-url');return;}
    const body=response.body;if(!body){finish('observer-error','missing-response-body');return;}
    matchedBodies.set(body,state);
    const originalGetReader=body.getReader,originalCancel=body.cancel;
    Object.defineProperty(body,'getReader',{configurable:true,writable:true,value:function(...args){
     let reader;try{reader=Reflect.apply(originalGetReader,this,args);}catch(error){if(this===body)state.fail('observer-error','reader-unavailable');throw error;}
     if(this===body)wrapReader(body,reader);return reader;
    }});
    Object.defineProperty(body,'cancel',{configurable:true,writable:true,value:function(...args){
     if(this===body)state.cancel('body-cancel');return Reflect.apply(originalCancel,this,args);
    }});
   }catch{finish('observer-error','body-observation-unavailable');}
  },()=>finish('fetch-rejection','fetch-rejected'));
  return promise;
 };
 Object.defineProperty(window,'__wfA1LoginObserve',{value:Object.freeze({
  count:()=>count,
  settled:index=>!!records[index]&&records[index].event!=='pending',
  read:index=>records[index]??null,
  summary:()=>({count,events:records.map(({event,status,classification,bytes,afterEofAbort,afterEofCancel})=>({event,status,classification,bytes,afterEofAbort,afterEofCancel}))})
 }),configurable:false,writable:false});
};

// This is the existing explicit independent /me read, not a second login or
// another consumption of Angular's response. Read one original body to EOF
// with fixed byte and time limits; return only non-authorizing identity fields.
export async function readCurrentLease(){
 const result={event:'pending',status:null,classification:'pending',data:null,bytes:0};
 try{
  const response=await fetch('/api/auth/me',{cache:'no-store',signal:AbortSignal.timeout(5000)});result.status=response.status;
  if(!response.body){result.event='missing-body';return result;}
  const reader=response.body.getReader(),buffer=new Uint8Array(2048);
  while(true){const {done,value}=await reader.read();if(done)break;if(!(value instanceof Uint8Array)||value.byteLength>buffer.length-result.bytes){await reader.cancel();result.event='oversize';result.classification='response-byte-limit';return result;}buffer.set(value,result.bytes);result.bytes+=value.byteLength;}
  result.event='eof';if(response.status!==200){result.classification='other-http';return result;}
  let v;try{v=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buffer.subarray(0,result.bytes)));}catch{result.classification='invalid-json';return result;}
  if(!v||typeof v!=='object'||typeof v.userName!=='string'||!['admin','viewer'].includes(v.role)||!['native','docker-writable-lab','docker-lab','restricted'].includes(v.mode)||typeof v.instance!=='string'||!/^[0-9A-F]{32}$/.test(v.instance)){result.classification='invalid-lease';return result;}
  const issued=Date.parse(v.issuedAtUtc),expires=Date.parse(v.expiresAtUtc),absolute=Date.parse(v.absoluteExpiresAtUtc),now=Date.parse(v.serverTimeUtc);
  if(![v.issuedAtUtc,v.expiresAtUtc,v.absoluteExpiresAtUtc,v.serverTimeUtc].every(x=>typeof x==='string')||!(issued<=now&&now<expires&&expires<=absolute&&expires-now<=1200000&&absolute-issued===28800000)){result.classification='invalid-lease';return result;}
  result.classification='typed-lease';result.data={userName:v.userName,role:v.role,mode:v.mode,instance:v.instance};return result;
 }catch{result.event='read-rejection';result.classification='transport-or-abort';return result;}
}
export function matchesLease(record,name,role,mode,instance){
 return record?.event==='eof'&&record.status===200&&record.classification==='typed-lease'&&record.data?.userName===name&&record.data.role===role&&record.data.mode===mode&&typeof record.data.instance==='string'&&/^[0-9A-F]{32}$/.test(record.data.instance)&&(instance===undefined||record.data.instance===instance);
}
