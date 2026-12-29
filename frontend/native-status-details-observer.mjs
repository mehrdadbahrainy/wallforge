// Test-only fixed endpoint bounded actual FetchBackend reader observer.
// Returns original fetch/read/cancel promises; no replay, clone, tee or extra read.
export const installDetailsObserver=()=>{
 const catalogueTarget=location.origin+'/api/host/firewall/status-details',records=[],matchedBodies=new WeakMap(),limit=2048;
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
  let target=null;try{if(typeof args[0]==='string'&&typeof (args[1]?.method??'GET')==='string'&&(args[1]?.method??'GET').toUpperCase()==='GET')target=new URL(args[0],location.href).href;}catch{}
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
     if(record.status!==200){let classification='other-http';if(record.status===409){classification='agent-or-other-conflict';if(raw.length<=2048){try{if(JSON.parse(raw)?.error==='Another firewall request is in progress.')classification='api-single-request-busy';}catch{classification='unclassified-conflict';}}}finish('eof',classification);return;}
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
 Object.defineProperty(window,'__wfD1DetailsObserve',{value:Object.freeze({
  count:()=>count,
  settled:index=>!!records[index]&&records[index].event!=='pending',
  read:index=>records[index]??null,
  summary:()=>({count,events:records.map(({event,status,classification,bytes,afterEofAbort,afterEofCancel})=>({event,status,classification,bytes,afterEofAbort,afterEofCancel}))})
 }),configurable:false,writable:false});
};
