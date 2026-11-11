import fs from 'node:fs';import path from 'node:path';import {base,root,runtime,compile,launch,closeEvidence} from './sw085Harness.mjs';
compile(path.join(root,'tests/fixtures/sw085NativeNetwork.cs'),path.join(runtime,'network.exe'));
const rows=[];
async function portOf(h){const until=Date.now()+3000;while(Date.now()<until){const out=h.frames.filter(f=>f.type==='O').map(f=>f.text).join('');const m=/readyPort=(\d+)/.exec(out);if(m)return Number(m[1]);if(h.frames.some(f=>f.type==='X'))throw Error('LISTENER_FAILED');await new Promise(r=>setTimeout(r,20));}throw Error('LISTENER_NOT_READY');}
try{for(const kind of ['tcp','udp']){
 const listeners=['a','b'].map(slot=>launch(slot,kind+'-listener',path.join(runtime,'network.exe'),[kind+'-listen','127.0.0.1','0'],{timeoutMs:9000}));const ports=await Promise.all(listeners.map(portOf));
 const clients=[];for(let i=0;i<2;i++)for(let j=0;j<2;j++)clients.push(launch(i?'b':'a',kind+'-to-'+(j?'b':'a'),path.join(runtime,'network.exe'),[kind,'127.0.0.1',String(ports[j])]).promise);
 const c=await Promise.all(clients),s=await Promise.all(listeners.map(h=>h.promise));rows.push({kind,ports,clients:c,servers:s});
}}finally{fs.writeFileSync(path.join(base,'cross-network.json'),JSON.stringify(rows,null,2));closeEvidence();}console.log(JSON.stringify(rows.map(r=>({kind:r.kind,clients:r.clients.map(c=>({slot:c.slot,name:c.name,out:c.out,code:c.exitCode,tree:c.treeTerminated})),servers:r.servers.map(s=>({slot:s.slot,out:s.out,tree:s.treeTerminated}))})),null,2));
