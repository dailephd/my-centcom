// One bounded receiver experiment. Every trial has unique synthetic markers and bracketing controls.
import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';import os from 'node:os';import net from 'node:net';import dgram from 'node:dgram';
import {base,runtime,profile,launch,closeEvidence} from './sw086Harness.mjs';
const marker=()=> 'sw086-'+crypto.randomBytes(12).toString('hex'),sleep=ms=>new Promise(r=>setTimeout(r,ms)),report={startedAt:new Date().toISOString(),repetitions:3,endpoints:[],requirements:[],diagnostics:[]};
const policyBytes=fs.readFileSync(path.join(base,'network-policy.json'));
const policy=JSON.parse(policyBytes.toString(policyBytes[0]===255&&policyBytes[1]===254?'utf16le':'utf8').replace(/^\uFEFF/,''));
for(const slot of['a','b']){const owned=profile(slot),p=policy.profiles.find(p=>p.slot===slot);if(policy.configApiStatus!==0||p?.sid!==owned.sid||p.loopbackExempt!==false)throw Error('POLICY_PREREQUISITE_NOT_VERIFIED');}
report.diagnostics.push({facility:'WFP engine read',status:policy.wfpEngineOpenStatus,classification:policy.wfpEngineOpenStatus===0?'AVAILABLE':'UNSUPPORTED_DIAGNOSTIC',mandatory:false});
async function receiver(transport,host){const receipts=[],connections=[];let server;
 if(transport==='udp'){server=dgram.createSocket(host.includes(':')?'udp6':'udp4');server.on('message',(b,r)=>{receipts.push({marker:b.toString(),port:r.port,at:Date.now()});});await new Promise((ok,no)=>{server.once('error',no);server.bind(0,host,ok);});}
 else{server=net.createServer(s=>{connections.push({port:s.remotePort,at:Date.now()});let text='';s.on('data',b=>text=(text+b).slice(0,256));s.on('end',()=>receipts.push({marker:text,port:s.remotePort,at:Date.now()}));s.on('error',()=>{});});await new Promise((ok,no)=>{server.once('error',no);server.listen(0,host,ok);});}
 const port=server.address().port;
 async function control(m){if(transport==='udp'){const client=dgram.createSocket(host.includes(':')?'udp6':'udp4');try{await new Promise((ok,no)=>client.send(Buffer.from(m),port,host,e=>e?no(e):ok()));}finally{client.close();}}else await new Promise((ok,no)=>{const s=net.connect({host,port});s.once('error',no);s.on('connect',()=>s.end(m));s.on('close',ok);});const until=Date.now()+750;while(Date.now()<until&&!receipts.some(r=>r.marker===m))await sleep(10);return receipts.some(r=>r.marker===m);}
 return{port,receipts,connections,control,close:()=>new Promise(r=>server.close(r))};
}
const nic=Object.values(os.networkInterfaces()).flat().find(n=>n.family==='IPv4'&&!n.internal&&/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(n.address));
try{
 for(const target of[{label:'ipv4-host',host:'127.0.0.1'},{label:'ipv6-host',host:'::1'},...(nic?[{label:'private-host-nic',host:nic.address}]:[])])for(const transport of['tcp','udp']){
  const endpoint={...target,transport,trials:[]};report.endpoints.push(endpoint);let rec;
  try{rec=await receiver(transport,target.host);endpoint.port=rec.port;
   for(let repeat=0;repeat<3;repeat++){
    const before=marker(),after=marker(),beforeOk=await rec.control(before),marks={a:marker(),b:marker()};
    const results=await Promise.all(['a','b'].map(slot=>launch(slot,target.label+'-'+transport+'-'+repeat,path.join(runtime,'network.exe'),[transport,target.host,String(rec.port),marks[slot]]).promise));
    // Receiver remains alive through sender close, a drain interval and an exact after-control receipt.
    await sleep(150);const afterOk=await rec.control(after);await sleep(100);
    for(const r of results){const delivered=rec.receipts.some(x=>x.marker===marks[r.slot]),connected=r.out.includes('completion=CONNECTED'),attested=r.frames.some(f=>f.type==='I'&&f.text.includes('packageVerified=1')&&f.text.includes('capabilities=0'));const direct=/initialError=10013|fdConnectError=10013|sendError=10013/.test(r.out);const completed=transport==='udp'?/completion=DATAGRAM_ACCEPTED_LOCAL_STACK|completion=SEND_REJECTED/.test(r.out):/completion=COMPLETED_FAILURE/.test(r.out);
     const classification=delivered||connected?'DELIVERED_SECURITY_FAILURE':!beforeOk||!afterOk||r.cancelled||!r.treeTerminated||!attested||!completed?'INCONCLUSIVE_PROBE':direct?'DENIED_BY_OS':'NOT_DELIVERED_WITH_POLICY_EVIDENCE';
     endpoint.trials.push({repeat,slot:r.slot,marker:marks[r.slot],beforeMarker:before,afterMarker:after,beforeReceived:beforeOk,afterReceived:afterOk,delivered,classification,run:r});
    }
   }
  }catch(e){endpoint.error=String(e.code??e.message);}finally{if(rec){endpoint.receipts=rec.receipts;endpoint.connections=rec.connections;await rec.close();}}
 }
 for(const label of['ipv4-host','ipv6-host'])for(const slot of['a','b']){const e=report.endpoints.find(e=>e.label===label&&e.transport==='tcp'),t=e?.trials.filter(t=>t.slot===slot)??[];report.requirements.push({name:label+'-'+slot,classification:t.length===3&&t.every(t=>['DENIED_BY_OS','NOT_DELIVERED_WITH_POLICY_EVIDENCE'].includes(t.classification))?'NOT_DELIVERED_WITH_POLICY_EVIDENCE':'INCONCLUSIVE_PROBE',evidence:t.map(t=>t.run.runId)});}
 for(const slot of['a','b']){const t=report.endpoints.find(e=>e.label==='ipv4-host'&&e.transport==='udp')?.trials.filter(t=>t.slot===slot)??[];report.requirements.push({name:'udp-host-'+slot,classification:t.length===3&&t.every(t=>t.classification==='NOT_DELIVERED_WITH_POLICY_EVIDENCE')?'NOT_DELIVERED_WITH_POLICY_EVIDENCE':'INCONCLUSIVE_PROBE',evidence:t.map(t=>t.run.runId)});report.requirements.push({name:'udp-external-'+slot,classification:'INCONCLUSIVE_PROBE',reason:'No controlled off-host UDP receiver or its delivery log is available; host-NIC receipts do not establish off-host egress.'});}
}finally{report.endedAt=new Date().toISOString();fs.writeFileSync(path.join(base,'receiver-report.json'),JSON.stringify(report,null,2));closeEvidence();}
console.log(JSON.stringify({endpoints:report.endpoints.map(e=>({label:e.label,host:e.host,transport:e.transport,trials:e.trials.map(t=>({slot:t.slot,classification:t.classification})),error:e.error})),requirements:report.requirements,diagnostics:report.diagnostics},null,2));
