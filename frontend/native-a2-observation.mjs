import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
// Test-only original Angular FetchBackend A2 catalogue / lifecycle reader observer.
// Returns original fetch/read/cancel promises; no replay, clone, tee or extra read.
export const installA2Observer=()=>{
 const targets={catalogue:['GET','/api/host/firewall/application-profiles',400000],apply:['POST','/api/host/firewall/changes/apply',524288],confirm:['POST','/api/host/firewall/changes/confirm',2048],rollback:['POST','/api/host/firewall/changes/rollback',2048]};
 const records=Object.fromEntries(Object.keys(targets).map(k=>[k,[]])),counts=Object.fromEntries(Object.keys(targets).map(k=>[k,0])),matchedBodies=new WeakMap();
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
  let target=null,method=null;try{if(typeof args[0]==='string'&&typeof (args[1]?.method??'GET')==='string'){method=(args[1]?.method??'GET').toUpperCase();target=new URL(args[0],location.href).href;}}catch{}
  const key=Object.keys(targets).find(k=>method===targets[k][0]&&target===location.origin+targets[k][1]);if(!key)return promise;
  const limit=targets[key][2];counts[key]++;if(counts[key]>64)return promise;
  const record={event:'pending',status:null,classification:'pending',bytes:0,afterEofAbort:false,afterEofCancel:false,data:null,request:null};records[key].push(record);
  try{const raw=args[1]?.body;if(method==='GET'){if(raw!=null)throw Error('unexpected catalogue body');}else{if(typeof raw!=='string'||new TextEncoder().encode(raw).length>=16384)throw Error('bounded lifecycle request');const value=JSON.parse(raw);if(!value||Object.keys(value).length!==1||typeof value.changeId!=='string'||!/^[a-f0-9]{48}$/.test(value.changeId))throw Error('invalid lifecycle request');record.request=value;}}catch{record.event='observer-error';record.classification='invalid-request';return promise;}
  const signal=args[1]?.signal;let buffer=null,terminal=false;
  const finish=(event,classification)=>{if(terminal)return;terminal=true;record.event=event;record.classification=classification;buffer=null;if(signal instanceof AbortSignal&&event!=='eof')signal.removeEventListener('abort',onAbort);};
  const onAbort=()=>{if(record.event==='eof'){record.afterEofAbort=true;return;}finish('abort','original-signal-abort');};
  const state={reader:null,fail:finish,cancel:(kind)=>{if(record.event==='eof')record.afterEofCancel=true;else finish('cancel',kind);},consume:value=>{
   if(terminal)return;
   if(value.done){
    try{
     const raw=new TextDecoder('utf-8',{fatal:true}).decode(buffer?.subarray(0,record.bytes));
     // Both success and negative HTTP JSON must be actual original EOF.

     try{record.data=JSON.parse(raw);finish('eof','body-json');}catch{finish('eof','invalid-json');}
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
 Object.defineProperty(window,'__wfA2Observe',{value:Object.freeze({
  count:key=>counts[key],
  settled:(key,index)=>!!records[key]?.[index]&&records[key][index].event!=='pending',
  take:(key,index)=>{const r=records[key]?.[index];if(!r||r.event==='pending')return null;const out={...r};r.data=null;r.request=null;return out;},
  summary:()=>({counts,events:Object.fromEntries(Object.keys(records).map(key=>[key,records[key].map(({event,status,classification,bytes,afterEofAbort,afterEofCancel})=>({event,status,classification,bytes,afterEofAbort,afterEofCancel}))]))})
 }),configurable:false,writable:false});
};

const fixedEndpoints={catalogue:['GET','/api/host/firewall/application-profiles'],apply:['POST','/api/host/firewall/changes/apply'],confirm:['POST','/api/host/firewall/changes/confirm'],rollback:['POST','/api/host/firewall/changes/rollback']};
export async function observeA2(page){await page.addInitScript(installA2Observer);}
export async function observeA2Click(page,key,button,status=200){
 assert.ok(Object.hasOwn(fixedEndpoints,key),'fixed A2 endpoint only');const [method,endpoint]=fixedEndpoints[key],origin=new URL(page.url()).origin;
 const offset=await page.evaluate(key=>window.__wfA2Observe.count(key),key);assert.ok(offset<64,'bounded A2 observation count');
 const response=page.waitForResponse(r=>new URL(r.url()).href===origin+endpoint&&r.request().method()===method,{timeout:15000});
 const [wire]=await Promise.all([response,button.click()]);assert.equal(wire.status(),status,'exact A2 HTTP response status');
 await page.waitForFunction(([key,index])=>window.__wfA2Observe.settled(key,index),[key,offset],{timeout:10000});
 const seen=await page.evaluate(([key,index])=>({count:window.__wfA2Observe.count(key),record:window.__wfA2Observe.take(key,index)}),[key,offset]);assert.equal(seen.count,offset+1,'exactly one application A2 request');
 const r=seen.record;assert.ok(r?.event==='eof'&&r.classification==='body-json','original A2 reader must finish JSON EOF: '+(r?.event??'missing')+' '+(r?.classification??'missing'));assert.equal(r.status,status);
 if(method==='POST')assert.ok(isDeepStrictEqual(r.request,wire.request().postDataJSON()),'observed lifecycle request matches actual network POST');else assert.equal(wire.request().postData(),null);
 assert.ok(r.data&&!Array.isArray(r.data)&&typeof r.data==='object');return {request:r.request,response:r.data,status:r.status};
}
