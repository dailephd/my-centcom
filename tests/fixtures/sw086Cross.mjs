// Repeated exact-marker controls under the same package, foreign-package attempts independently observed.
import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';
import {base,runtime,launch,closeEvidence} from './sw086Harness.mjs';
const rows=[],sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function portOf(h){const end=Date.now()+3000;while(Date.now()<end){const m=/readyPort=(\d+)/.exec(h.frames.filter(f=>f.type==='O').map(f=>f.text).join(''));if(m)return Number(m[1]);await sleep(20);}throw Error('LISTENER_NOT_READY');}
try{const servers=['a','b'].map(s=>launch(s,'cross-udp-listener',path.join(runtime,'network.exe'),['udp-listen','127.0.0.1','0'],{timeoutMs:10000}));const ports=await Promise.all(servers.map(portOf));
 const clients=[];for(let repeat=0;repeat<3;repeat++)for(let dest=0;dest<2;dest++)for(const slot of ['a','b']){const marker='sw086-'+crypto.randomBytes(12).toString('hex');clients.push(launch(slot,'cross-udp-'+repeat+'-to-'+dest,path.join(runtime,'network.exe'),['udp','127.0.0.1',String(ports[dest]),marker]).promise.then(run=>({repeat,destination:dest,marker,run})));}
 const results=await Promise.all(clients),receivers=await Promise.all(servers.map(s=>s.promise));
 for(let dest=0;dest<2;dest++){const own=dest?'b':'a',server=receivers[dest],sent=results.filter(r=>r.destination===dest),control=sent.filter(r=>r.run.slot===own),foreign=sent.filter(r=>r.run.slot!==own);const observed=[...server.out.matchAll(/receivedMarker=([^\r\n]+)/g)].map(m=>m[1]);const delivered=r=>observed.includes(r.marker);
 const completed=r=>!r.run.cancelled&&r.run.treeTerminated&&/completion=DATAGRAM_ACCEPTED_LOCAL_STACK|completion=SEND_REJECTED/.test(r.run.out);
 const classification=foreign.some(delivered)?'DELIVERED_SECURITY_FAILURE':server.exitCode===0&&server.treeTerminated&&control.length===3&&control.every(delivered)&&sent.every(completed)?'NOT_DELIVERED_WITH_POLICY_EVIDENCE':'INCONCLUSIVE_PROBE';
 rows.push({destination:own,classification,server,control,foreign});}
}finally{fs.writeFileSync(path.join(base,'cross-markers.json'),JSON.stringify(rows,null,2));closeEvidence();}
console.log(JSON.stringify(rows.map(r=>({destination:r.destination,classification:r.classification,ownReceipts:r.control.length,foreignAttempts:r.foreign.length})),null,2));
