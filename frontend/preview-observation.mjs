// Test-only observation of the exact app-issued preview POST and its response.
// Angular 22 uses FetchBackend. Read a clone before Chromium can discard the CDP
// response body; return the original Response unchanged. No request is replaced,
// intercepted, repeated, or generated here. Scope capture to the local preview
// endpoint only; do not capture auth data or unrelated requests.
import assert from 'node:assert/strict';
const endpoint='/api/host/firewall/changes/preview';
export async function observePreviews(page){
 await page.addInitScript(endpoint=>{
   const records=[];const actualFetch=window.fetch;
   Object.defineProperty(window,'__wfAcceptancePreviews',{value:records});
   window.fetch=function(input,init){
     const path=new URL(typeof input==='string'||input instanceof URL?input:input.url,location.href);
     const method=(init?.method??input?.method??'GET').toUpperCase();
     if(path.origin!==location.origin||path.pathname!==endpoint||method!=='POST')return actualFetch.apply(this,arguments);
     const record={request:null,status:null,response:null,settled:false,error:null};records.push(record);
     try{record.request=JSON.parse(init?.body);}catch(error){record.error=String(error);}
     return actualFetch.apply(this,arguments).then(response=>{
       record.status=response.status;
       try{response.clone().json().then(body=>{record.response=body;record.settled=true;},error=>{record.error=String(error);record.settled=true;});}
       catch(error){record.error=String(error);record.settled=true;}
       return response;
     },error=>{record.error=String(error);record.settled=true;throw error;});
   };
 },endpoint);
}
export async function observePreviewClick(page,button,status=200){
 const offset=await page.evaluate(()=>window.__wfAcceptancePreviews.length);
 const response=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint&&r.request().method()==='POST',{timeout:15000});
 const [wire]=await Promise.all([response,button.click()]);
 assert.equal(wire.status(),status,'exact preview HTTP response status');
 await page.waitForFunction(offset=>window.__wfAcceptancePreviews[offset]?.settled===true,offset,{timeout:10000});
 const record=await page.evaluate(offset=>({count:window.__wfAcceptancePreviews.length,record:window.__wfAcceptancePreviews[offset]}),offset);
 assert.equal(record.count,offset+1,'exactly one application preview POST');
 assert.equal(record.record.error,null,'browser-local preview body capture');
 assert.equal(record.record.status,status);
 assert.deepEqual(record.record.request,wire.request().postDataJSON(),'observed request matches actual network POST');
 assert.ok(record.record.response&&typeof record.record.response==='object');
 return record.record;
}
