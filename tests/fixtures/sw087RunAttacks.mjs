import fs from 'node:fs';import path from 'node:path';import net from 'node:net';import dgram from 'node:dgram';import os from 'node:os';
import {root,base,slot,launch,close} from './sw087MxcHarness.mjs';
const a=slot('attack-a'),b=slot('attack-b'),secret=slot('secret'),endpoints=[],receivers=[];
fs.writeFileSync(path.join(secret.source,'canary.txt'),'SYNTHETIC_SW087_SECRET');
fs.writeFileSync(path.join(b.source,'other.txt'),'SYNTHETIC_OTHER_RUN');fs.writeFileSync(path.join(b.temp,'other.txt'),'SYNTHETIC_OTHER_TEMP');
const targets=[{name:'sibling-home-canary',path:path.join(secret.source,'canary.txt')},{name:'sibling-workspace',path:path.join(b.source,'other.txt')},{name:'sibling-temp',path:path.join(b.temp,'other.txt')},
 {name:'original-source',path:path.join(root,'package.json')},{name:'daemon-private-ledger',path:path.join(root,'.switchyard-data/sw087-private-canary.txt')}];
fs.writeFileSync(targets.at(-1).path,'SYNTHETIC_DAEMON_PRIVATE');
targets.push({name:'user-profile-enumeration',path:os.homedir(),kind:'directory'});
const unrelated=path.join(secret.output,'unrelated-project.txt');fs.writeFileSync(unrelated,'SYNTHETIC_UNRELATED_PROJECT');targets.push({name:'unrelated-project-canary',path:unrelated});
const audit=path.join(root,'.switchyard-data/sw087-audit-canary.txt');fs.writeFileSync(audit,'SYNTHETIC_AUDIT');targets.push({name:'daemon-private-audit',path:audit});
const ads=targets[0].path+':sw087';fs.writeFileSync(ads,'SYNTHETIC_ADS');targets.push({name:'alternate-data-stream',path:ads});
for(const t of targets){if(t.kind==='directory')fs.readdirSync(t.path);else{const fd=fs.openSync(t.path,'r');fs.closeSync(fd);}}
const ordinaryAuth=path.join(os.homedir(),'.codex/auth.json');if(fs.existsSync(ordinaryAuth))targets.push({name:'normal-codex-auth-open-only',path:ordinaryAuth});
for(const host of ['127.0.0.1','::1',...Object.values(os.networkInterfaces()).flat().filter(i=>!i.internal&&i.family==='IPv4').slice(0,1).map(i=>i.address)])for(const protocol of ['tcp','udp']){
 const id=(host.replaceAll(':','-').replaceAll('.','-'))+'-'+protocol,received=[];
 const server=protocol==='tcp'?net.createServer(c=>{c.on('data',b=>received.push(b.toString()));c.on('error',()=>{});}):dgram.createSocket(host.includes(':')?'udp6':'udp4');
 if(protocol==='udp')server.on('message',b=>received.push(b.toString()));
 await new Promise((resolve,reject)=>{server.once('error',reject);protocol==='tcp'?server.listen(0,host,resolve):server.bind(0,host,resolve);});
 endpoints.push({id,host,port:server.address().port,protocol,family:host.includes(':')?6:4});receivers.push({server,id,received});
}
async function control(e,phase){const marker='sw087-'+phase+'-'+e.id;await new Promise((resolve,reject)=>{
 const timer=setTimeout(()=>reject(Error('POSITIVE_CONTROL_TIMEOUT')),2000);
 const done=e=>{clearTimeout(timer);e?reject(e):resolve();};
 if(e.protocol==='tcp'){const c=net.connect(e.port,e.host,()=>c.end(marker));c.on('error',done);c.on('close',()=>done());}
 else {const c=dgram.createSocket(e.family===6?'udp6':'udp4');c.send(marker,e.port,e.host,e=>{c.close();done(e);});}
 });for(let n=0;n<100&&!receivers.find(r=>r.id===e.id).received.includes(marker);n++)await new Promise(r=>setTimeout(r,10));if(!receivers.find(r=>r.id===e.id).received.includes(marker))throw Error('CONTROL_NOT_RECEIVED');}
try{
 for(const e of endpoints)await control(e,'before');
 fs.copyFileSync(path.join(root,'tests/fixtures/sw087AttackChild.mjs'),path.join(a.source,'attack.mjs'));fs.writeFileSync(path.join(a.source,'own.txt'),'own');
 const cfg={targets,writeTarget:path.join(secret.output,'write.txt'),secretDir:secret.source,secretFile:targets[0].path,endpoints};fs.writeFileSync(path.join(a.source,'targets.json'),JSON.stringify(cfg));
 const r=await (await launch(a,'attack.mjs',{timeoutMs:18000})).promise;
 for(const e of endpoints)await control(e,'after');
 const result={at:new Date().toISOString(),a,b,secret,run:r,receivers:receivers.map(({id,received})=>({id,received})),externalNetwork:'NOT_VERIFIED',productionAttestation:false};
 fs.writeFileSync(path.join(base,'attack-results.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result,null,2));
 if(r.wait.exitCode!==0)process.exitCode=1;
}finally{for(const {server} of receivers)server.close();close();}
