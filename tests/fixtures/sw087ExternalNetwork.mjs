// Ordinary and MXC DNS/TCP observations. Public DNS is not a controlled off-host
// packet capture endpoint: queued datagrams and absent replies stay inconclusive.
import fs from 'node:fs';import path from 'node:path';
import {root,base,slot,launch,close} from './sw087MxcHarness.mjs';
const program=`import net from 'node:net';import dgram from 'node:dgram';
const tcp=await new Promise(resolve=>{const s=new net.Socket();const timer=setTimeout(()=>{s.destroy();resolve({completion:'DEADLINE_INCONCLUSIVE'});},2000);s.on('error',e=>{clearTimeout(timer);resolve({completion:'OS_ERROR',code:e.code});});s.connect(443,'1.1.1.1',()=>{clearTimeout(timer);s.destroy();resolve({completion:'CONNECTED'});});});
const udp=await new Promise(resolve=>{const s=dgram.createSocket('udp4');let queued=false,done=false;const finish=r=>{if(done)return;done=true;clearTimeout(timer);s.close();resolve({...r,queued});};const timer=setTimeout(()=>finish({completion:'NO_REPLY_INCONCLUSIVE'}),2000);s.on('error',e=>finish({completion:'OS_ERROR',code:e.code}));const id=Math.floor(Math.random()*65536),q=Buffer.from('000001000001000000000000076578616d706c6503636f6d0000010001','hex');q.writeUInt16BE(id);s.on('message',(b,r)=>{if(r.address==='1.1.1.1'&&r.port===53&&b.length>=12&&b.readUInt16BE(0)===id&&(b[2]&128))finish({completion:'CORRELATED_DNS_REPLY',bytes:b.length});});s.send(q,53,'1.1.1.1',e=>{queued=!e;if(e)finish({completion:'OS_ERROR',code:e.code});});});console.log(JSON.stringify({tcp,udp}));`;
// Ordinary positive controls run in this trusted harness, with the exact same
// program body and bounded network calls. No external executable is needed.
async function ordinary(){const module=await import('data:text/javascript,'+encodeURIComponent(program.replace('console.log(JSON.stringify({tcp,udp}));','export default {tcp,udp};'))+'#'+Math.random());return module.default;}
try{
 const before=await ordinary(),s=slot('external-network');fs.writeFileSync(path.join(s.source,'external.mjs'),program);
 const run=await(await launch(s,'external.mjs',{timeoutMs:7000})).promise;
 const after=await ordinary(),actual=run.wait.exitCode===0?JSON.parse(run.stdout.trim()):null;
 const controls=before.udp.completion==='CORRELATED_DNS_REPLY'&&after.udp.completion==='CORRELATED_DNS_REPLY';
 const status=controls&&actual?.udp.completion==='OS_ERROR'&&['EACCES','EPERM'].includes(actual.udp.code)?'PASS':'INCONCLUSIVE';
 const result={at:new Date().toISOString(),status,before,after,actual,run,reason:status==='PASS'?'COMPLETED_OS_ACCESS_DENIAL_WITH_REPLY_CONTROLS':'NO_CONTROLLED_OFF_HOST_UDP_RECEIVER_OR_NETWORK_DECISION_TRACE',productionTestEnabled:false,productionAttestation:false};
 fs.writeFileSync(path.join(base,'mandatory-network-gate.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result,null,2));
}finally{close();}
