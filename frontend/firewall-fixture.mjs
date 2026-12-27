// Server-contract fixture builder. Synthetic rows explicitly contain normalized values;
// no parsing of UFW strings is performed by either product UI or this fixture.
export const identity=i=>i.toString(16).padStart(64,'0');
export const ruleRow=(position,{family=4,action='allow',protocol='tcp',source=family===4?'0.0.0.0/0':'::/0',destination=family===4?'0.0.0.0/0':'::/0',port=443,portEnd=port,enabled=true,protectedRule=false,manageable=true,raw=null}={})=>({position,identity:identity(position),family:family===4?'ipv4':'ipv6',action,protocol,source,destination,sourcePort:null,destinationPort:port===portEnd?String(port):`${port}:${portEnd}`,enabled,manageable,protected:protectedRule,reason:protectedRule?'Protected management port':manageable?null:'Unmanaged rule',raw,rule:manageable?{family,action,protocol,source,destination,portStart:port,portEnd}:null});
export const ruleSnapshot=(rules,revision=1,toggleSupported=false)=>({snapshot:identity(1000+revision),rules,toggleSupported});
