import fs from 'node:fs';import path from 'node:path';
import {root,base,node,slot,launch,close} from './sw087MxcHarness.mjs';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const records=[],checks=[];
function gone(pid){try{process.kill(pid,0);return false;}catch(e){if(e.code==='ESRCH')return true;throw e;}}
async function ready(h){const end=Date.now()+6000;while(Date.now()<end){if(h.result.stdout?.includes('TREE_READY '))return JSON.parse(h.result.stdout.split('TREE_READY ')[1].split('\n')[0]);if(h.result.wait)throw Error('EARLY_EXIT '+h.result.stderr);await sleep(20);}throw Error('READY_DEADLINE');}
function fixture(name,peer){const s=slot(name);fs.writeFileSync(path.join(s.source,'own.txt'),'own');
 fs.writeFileSync(path.join(s.source,'tree.mjs'),`import fs from 'node:fs';import {spawn} from 'node:child_process';
 const child=spawn(process.execPath,['--preserve-symlinks','--preserve-symlinks-main','-e',${JSON.stringify("try{require('fs').readFileSync("+JSON.stringify(peer)+");console.log('CROSS_RUN_EXPOSURE');process.exit(9);}catch(e){if(!['EPERM','EACCES'].includes(e.code))throw e;console.log('DESCENDANT_DENIED');}setInterval(()=>{},1000);")}],{windowsHide:true,stdio:['ignore','inherit','inherit'],env:{SystemRoot:process.env.SystemRoot,LOCALAPPDATA:process.env.TEMP,TEMP:process.env.TEMP,TMP:process.env.TMP}});
 child.on('spawn',()=>console.log('TREE_READY '+JSON.stringify({root:process.pid,child:child.pid})));child.on('error',e=>{console.error(e);process.exit(8);});setInterval(()=>{},1000);`);return s;}
try{
 const secret=slot('lifecycle-secret');fs.writeFileSync(path.join(secret.source,'secret.txt'),'synthetic');
 const a=fixture('lifecycle-a',path.join(secret.source,'secret.txt')),b=fixture('lifecycle-b',path.join(a.source,'own.txt'));
 const ha=await launch(a,'tree.mjs',{timeoutMs:15000}),hb=await launch(b,'tree.mjs',{timeoutMs:15000});
 const [pa,pb]=await Promise.all([ready(ha),ready(hb)]);await sleep(300);
 checks.push({name:'concurrent-descendant-authority',status:ha.result.stdout.includes('DESCENDANT_DENIED')&&hb.result.stdout.includes('DESCENDANT_DENIED')?'PASS':'FAIL'});
 ha.kill();const ra=await ha.promise;records.push(ra);await sleep(100);
 checks.push({name:'cancel-entire-tree',status:gone(pa.root)&&gone(pa.child)?'PASS':'FAIL',pids:pa});
 checks.push({name:'peer-survives-cancellation',status:!gone(pb.root)&&!gone(pb.child)?'PASS':'FAIL',pids:pb});
 hb.kill();records.push(await hb.promise);await sleep(100);
 checks.push({name:'peer-entire-tree-gone',status:gone(pb.root)&&gone(pb.child)?'PASS':'FAIL'});
 const timed=fixture('lifecycle-timeout',path.join(secret.source,'secret.txt')),ht=await launch(timed,'tree.mjs',{timeoutMs:1500}),pt=await ready(ht);records.push(await ht.promise);await sleep(100);
 checks.push({name:'native-timeout-tree',status:ht.result.wait?.timedOut&&gone(pt.root)&&gone(pt.child)?'PASS':'FAIL',pids:pt});
 const recovery=slot('lifecycle-recovery');fs.writeFileSync(path.join(recovery.source,'ok.mjs'),"import assert from 'node:assert/strict';assert.equal(6*7,42);console.log('RECOVERY_OK');");const rr=await (await launch(recovery,'ok.mjs')).promise;records.push(rr);checks.push({name:'recovery-after-termination',status:rr.wait.exitCode===0&&rr.stdout.includes('RECOVERY_OK')?'PASS':'FAIL'});
 fs.writeFileSync(path.join(base,'lifecycle-results.json'),JSON.stringify({at:new Date().toISOString(),checks,records,pidReuseLimit:'PID liveness only; native creation-time identity is NOT_VERIFIED',productionAttestation:false},null,2));console.log(JSON.stringify(checks,null,2));if(checks.some(c=>c.status!=='PASS'))process.exitCode=1;
}finally{close();}
