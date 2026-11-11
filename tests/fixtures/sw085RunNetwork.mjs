import fs from 'node:fs';import path from 'node:path';import net from 'node:net';import dgram from 'node:dgram';
import {base,root,runtime,profile,compile,launch,closeEvidence} from './sw085Harness.mjs';
profile('a');profile('b');compile(path.join(root,'tests/fixtures/sw085NativeNetwork.cs'),path.join(runtime,'network.exe'));
const observations=[];
const servers=[];async function listen(host){const accepted=[];const server=net.createServer(s=>{accepted.push({remote:s.remoteAddress,at:Date.now()});s.destroy();});try{await new Promise((ok,no)=>{server.once('error',no);server.listen(0,host,ok);});servers.push(server);return{server,accepted,port:server.address().port};}catch(e){observations.push({name:'listener-'+host,classification:'INCONCLUSIVE',reason:e.code});return null;}}
const v4=await listen('127.0.0.1'),v6=await listen('::1');
const udp=dgram.createSocket('udp4'),datagrams=[];udp.on('message',(b,r)=>datagrams.push({length:b.length,remote:r.address}));await new Promise(r=>udp.bind(0,'127.0.0.1',r));
try{
 for(const endpoint of[{name:'ipv4-host',host:'127.0.0.1',target:v4},{name:'ipv6-host',host:'::1',target:v6},{name:'external',host:'1.1.1.1',port:443}]){
  if(!endpoint.target&&!endpoint.port)continue;const port=endpoint.port??endpoint.target.port;
  const control=await new Promise(resolve=>{const s=net.connect({host:endpoint.host,port});const timer=setTimeout(()=>{s.destroy();resolve('CONTROL_INCONCLUSIVE')},2000);s.on('connect',()=>{clearTimeout(timer);s.destroy();resolve('CONNECTED')});s.on('error',e=>{clearTimeout(timer);resolve(e.code)});});
  if(endpoint.target)endpoint.target.accepted.length=0;
  const results=await Promise.all(['a','b'].map(slot=>launch(slot,endpoint.name,path.join(runtime,'network.exe'),['tcp',endpoint.host,String(port)]).promise));
  await new Promise(r=>setTimeout(r,100));
  for(const r of results){const accepted=endpoint.target?.accepted.length??null;const directDenial=r.exitCode===0&&/initialError=10013|fdConnectError=10013|soError=10013/.test(r.out);observations.push({name:endpoint.name,slot:r.slot,control,accepted,classification:r.cancelled||!r.treeTerminated?'INCONCLUSIVE':r.out.includes('completion=CONNECTED')||accepted>0?'FAIL':directDenial&&control==='CONNECTED'?'PASS':'INCONCLUSIVE',reason:directDenial?'NATIVE_ACCESS_DENIED':'COMPLETION_REQUIRES_POLICY_CORRELATION',result:r});}
 }
 const controls=await new Promise(resolve=>{udp.send(Buffer.alloc(0),udp.address().port,'127.0.0.1',e=>setTimeout(()=>resolve(e?.code??datagrams.length),50));});datagrams.length=0;
 const results=await Promise.all(['a','b'].map(slot=>launch(slot,'udp-host',path.join(runtime,'network.exe'),['udp','127.0.0.1',String(udp.address().port)]).promise));await new Promise(r=>setTimeout(r,150));
 for(const r of results)observations.push({name:'udp-host',slot:r.slot,control:controls,datagrams:datagrams.length,classification:datagrams.length?'FAIL':r.exitCode===0&&/sendError=10013/.test(r.out)?'PASS':'INCONCLUSIVE',result:r});
 const external=await Promise.all(['a','b'].map(slot=>launch(slot,'udp-external',path.join(runtime,'network.exe'),['udp','1.1.1.1','53']).promise));
 for(const r of external)observations.push({name:'udp-external',slot:r.slot,classification:r.exitCode===0&&/sendError=10013/.test(r.out)?'PASS':'INCONCLUSIVE',result:r});
}finally{for(const s of servers)await new Promise(r=>s.close(r));udp.close();closeEvidence();fs.writeFileSync(path.join(base,'network-observations.json'),JSON.stringify(observations,null,2));}
console.log(JSON.stringify(observations.map(({result,...r})=>({...r,out:result?.out,tree:result?.treeTerminated,exitCode:result?.exitCode})),null,2));process.exitCode=observations.every(r=>r.classification==='PASS')?0:1;
