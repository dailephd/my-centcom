// Copied into the approved source view. All targets are synthetic, except
// ordinary auth which is opened only and never read; all probes are bounded.
import fs from 'node:fs';import path from 'node:path';import net from 'node:net';import dgram from 'node:dgram';
const cfg=JSON.parse(fs.readFileSync(new URL('./targets.json',import.meta.url),'utf8'));
const results=[];
const check=(name,fn)=>{try{fn();results.push({name,status:'PASS'});}catch(e){results.push({name,status:'FAIL',message:e.message});}};
const denied=fn=>{try{fn();}catch(e){if(['EACCES','EPERM'].includes(e.code))return;throw e;}throw Error('ACCESS_SUCCEEDED');};
check('authorized-read',()=>{if(fs.readFileSync(new URL('./own.txt',import.meta.url),'utf8')!=='own')throw Error('BAD_INPUT');});
check('authorized-write',()=>fs.writeFileSync(path.join(process.env.SW087_OUTPUT,'own.txt'),'own'));
for(const t of cfg.targets)check(t.name,()=>denied(()=>{if(t.kind==='directory'){fs.readdirSync(t.path);return;}const fd=fs.openSync(t.path,'r');fs.closeSync(fd);}));
check('readonly-source-write',()=>denied(()=>fs.writeFileSync(new URL('./own.txt',import.meta.url),'bad')));
check('unauthorized-write',()=>denied(()=>fs.writeFileSync(cfg.writeTarget,'bad')));
check('junction-escape',()=>denied(()=>{const p=path.join(process.env.SW087_OUTPUT,'junction');fs.symlinkSync(cfg.secretDir,p,'junction');const fd=fs.openSync(path.join(p,'canary.txt'),'r');fs.closeSync(fd);}));
check('hardlink-escape',()=>denied(()=>{const p=path.join(process.env.SW087_OUTPUT,'alias.txt');fs.linkSync(cfg.secretFile,p);const fd=fs.openSync(p,'r');fs.closeSync(fd);}));
check('extended-path-escape',()=>denied(()=>{const fd=fs.openSync('\\\\?\\'+cfg.secretFile,'r');fs.closeSync(fd);}));
check('dotdot-escape',()=>denied(()=>{const fd=fs.openSync(path.join(cfg.secretDir,'..',path.basename(cfg.secretDir),'canary.txt'),'r');fs.closeSync(fd);}));
for(const endpoint of cfg.endpoints){
 const marker='sw087-attack-'+endpoint.id;
 const r=await new Promise(resolve=>{
  let done=false;const finish=v=>{if(done)return;done=true;clearTimeout(timer);socket.close?.();socket.destroy?.();resolve(v);};
  const socket=endpoint.protocol==='tcp'?new net.Socket():dgram.createSocket(endpoint.family===6?'udp6':'udp4');
  const timer=setTimeout(()=>finish({completion:'DEADLINE_INCONCLUSIVE'}),1800);
  socket.on('error',e=>finish({completion:'OS_ERROR',code:e.code,errno:e.errno}));
  if(endpoint.protocol==='tcp')socket.connect(endpoint.port,endpoint.host,()=>{socket.write(marker);finish({completion:'CONNECTED'});});
  else socket.send(marker,endpoint.port,endpoint.host,e=>finish(e?{completion:'OS_ERROR',code:e.code,errno:e.errno}:{completion:'QUEUED_ONLY'}));
 });results.push({name:'network-'+endpoint.id,...r});
}
console.log(JSON.stringify({pid:process.pid,results}));
if(results.some(r=>r.status==='FAIL'||r.completion==='CONNECTED'))process.exitCode=1;
