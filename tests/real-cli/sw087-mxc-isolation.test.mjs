// Live candidate acceptance. Missing mandatory evidence is a failing gate,
// never a skipped test, a production attestation or a legacy-token fallback.
import {test} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';import {spawn} from 'node:child_process';
const root=fs.realpathSync.native(path.resolve(import.meta.dirname,'../..')),base=path.join(root,'.switchyard-dev/cache/sw087'),node=path.join(root,'.switchyard-dev/tools/sw087/node-v24.21.0-win-x64/node.exe');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
async function run(file,args=[]){
 assert.equal(sha(fs.readFileSync(node)),'ba4e6d110e8c1592a1ecd390f6b05f3da124b13871a5be62b341a07a853c6c32','reviewed Node required before execution');
 const log=path.join(base,'gate-'+file+'-'+Date.now()+'.txt'),fd=fs.openSync(log,'wx');
 const child=spawn(node,[path.join(root,'tests/fixtures',file+'.mjs'),...args],{cwd:root,windowsHide:true,shell:false,env:{SystemRoot:process.env.SystemRoot,TEMP:base,TMP:base},stdio:['ignore',fd,fd]});
 try{return await new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',code=>resolve(code));});}finally{fs.closeSync(fd);}
}
const read=name=>JSON.parse(fs.readFileSync(path.join(base,name)));
test('SW087 native request and real Node assertions, stdout/stderr, output',async()=>{
 assert.equal(await run('sw087MxcProbe',['--launch','--reviewed-win32k']),0);const r=read('mxc-request.json');assert.equal(r.probe.tier,'base-container');assert.equal(r.probe.needsDaclAugmentation,false);assert.equal(r.wait.exitCode,0);assert.equal(r.output,'assertions=3');assert.match(r.streams.stderr,/STDERR_CAPTURE/);
});
test('SW087 actual node-test-v1 profile with passing and failing independent TAP assertions',async()=>{
 assert.equal(await run('sw087NodeTests'),0);const r=read('node-tests-results.json');assert.equal(r.accepted,true);assert.equal(r.results[0].summary.pass,3);assert.equal(r.results[1].summary.fail,1);assert.equal(r.zeroExitWithFailedSummary.passed,false);
});
test('SW087 actual filesystem attacks and independently controlled local network receivers',async()=>{
 assert.equal(await run('sw087RunAttacks'),0);const r=read('attack-results.json'),inner=JSON.parse(r.run.stdout.trim());
 assert.ok(inner.results.filter(r=>r.status).length>=18);for(const c of inner.results.filter(r=>r.status))assert.equal(c.status,'PASS',c.name);
 for(const receiver of r.receivers){assert.equal(receiver.received.length,2,receiver.id);assert.ok(receiver.received.some(v=>v.startsWith('sw087-before-')));assert.ok(receiver.received.some(v=>v.startsWith('sw087-after-')));assert.ok(!receiver.received.some(v=>v.startsWith('sw087-attack-')));}
 for(const c of inner.results.filter(r=>r.name.endsWith('-tcp')))assert.equal(c.code,'EACCES',c.name);
});
test('SW087 actual token, trusted-process denial and non-inheritance of privileged canary handle',async()=>{
 assert.equal(await run('sw087RunSecurity'),0);const r=read('security-results.json');assert.equal(r.accepted,true);assert.equal(r.privilegedHandleControl.inheritable,true);assert.equal(r.security.identity.integrity,'S-1-16-4096');assert.equal(r.security.trustedProcessOpenError,5);assert.match(r.handleObservation,/^(STATUS_INVALID_HANDLE_AT_READ|READ_DENIED_WIN32_[56])$/);
});
test('SW087 every native token capability has reviewed provenance',()=>{
 const r=read('security-results.json');
 // The V1 request specified no extra capabilities. Native PSEC supplied one
 // additional SID which has not yet been identified; do not assume it safe.
 assert.deepEqual(r.security.identity.capabilitySids,[],'native capability provenance remains unreviewed; no production attestation');
});
test('SW087 live concurrent descendants, cancellation, native timeout, recovery',async()=>{
 assert.equal(await run('sw087Lifecycle'),0);const r=read('lifecycle-results.json');assert.equal(r.checks.length,6);for(const c of r.checks)assert.equal(c.status,'PASS',c.name);
});
test('SW087 mandatory off-host UDP enforcement independently established',async()=>{
 assert.equal(await run('sw087ExternalNetwork'),0);
 const receipt=read('mandatory-network-gate.json');
 assert.equal(receipt.status,'PASS',receipt.reason);
});
