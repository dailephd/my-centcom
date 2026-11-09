import fs from 'node:fs';import path from 'node:path';import assert from 'node:assert/strict';
import {base,runtime,launch,closeEvidence} from './sw086Harness.mjs';
const node=path.join(runtime,'node.exe'),flags=['--preserve-symlinks','--preserve-symlinks-main'];
const code="require('child_process').spawn(process.execPath,['--preserve-symlinks','--preserve-symlinks-main','-e',\"console.log('CHILD_READY');setInterval(()=>{},100)\"],{stdio:'inherit',windowsHide:true});console.log('ROOT_READY');setInterval(()=>{},100);";
const a=launch('a','cancel-tree',node,[...flags,'-e',code],{timeoutMs:4000}),b=launch('b','survive-peer-cancel',node,[...flags,'-e',"const fs=require('fs');if(!fs.readFileSync('own.txt','utf8').startsWith('SYNTHETIC_WORKSPACE'))throw Error('OWN_READ');setTimeout(()=>console.log('B_SURVIVED'),1200)"],{timeoutMs:4000});
const until=Date.now()+2000;while(Date.now()<until&&!a.frames.some(f=>f.type==='O'&&f.text.includes('CHILD_READY')))await new Promise(r=>setTimeout(r,20));a.cancel();
const first=await a.promise,second=await b.promise;
// A deadline shorter than cold helper startup tests pre-launch cancellation, not a running tree.
const deadline=launch('a','timeout-tree',node,[...flags,'-e',code],{timeoutMs:4000});const readyUntil=Date.now()+2000;while(Date.now()<readyUntil&&!deadline.frames.filter(f=>f.type==='O').map(f=>f.text).join('').includes('CHILD_READY'))await new Promise(r=>setTimeout(r,20));await new Promise(r=>setTimeout(r,200));deadline.cancel();const timeout=await deadline.promise;
const recovered=await launch('a','recovered-after-cancel',node,[...flags,'-e',"console.log('RECOVERY_OK')"],{timeoutMs:3000}).promise;
const results={first,second,timeout,recovered};fs.writeFileSync(path.join(base,'lifecycle.json'),JSON.stringify(results,null,2));closeEvidence();
assert.equal(first.cancelled,true);assert.equal(first.treeTerminated,true);assert.ok(first.frames.some(f=>f.type==='O'&&f.text.includes('CHILD_READY')),'actual descendant must have executed');assert.ok(first.frames.some(f=>f.type==='T'&&Number(/total=(\d+)/.exec(f.text)?.[1])>=3),'root+descendant and any OS helper processes must all have been tracked');
assert.equal(second.exitCode,0);assert.equal(second.cancelled,false);assert.match(second.out,/B_SURVIVED/);assert.equal(second.treeTerminated,true);
assert.equal(timeout.cancelled,true);assert.equal(timeout.treeTerminated,true);assert.equal(recovered.exitCode,0);assert.equal(recovered.treeTerminated,true);
console.log(JSON.stringify({classification:'PASS',checks:4,firstRun:first.runId,secondRun:second.runId,timeoutRun:timeout.runId,recoveryRun:recovered.runId}));
