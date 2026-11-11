import {test} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';
import {fixture} from '../fixtures/sw088MxcHarness.mjs';
import {createMxcTestExecutor} from '../../apps/daemon/dist/runtime/mxcExecution.js';
test('C06 MXC adapter uses actual fixed Node tests, independent TAP and existing Job evidence',{timeout:30000},async()=>{
 const f=fixture();try{
  const s=f.prepare("import {test} from 'node:test';import assert from 'node:assert/strict';test('real assertion',()=>assert.equal(6*7,42));");
  const h=f.run(s),r=await h.promise;assert.equal(r.passed,true,JSON.stringify(r));assert.equal(r.identity,'MXC_PROCESS_CONTAINER_SYNTHETIC');assert.equal(r.treeTerminated,true);assert.equal(r.summary.pass,1);
  assert.equal((await f.executor.run({runId:h.runId,profileId:'node-test-v1',workspaceRoot:s.ws,tempDir:s.temp,expectedMinTests:1,observer:{lifecycle(){},chunk(){}}})).refused,'DUPLICATE_RUN_ID');
  const bad=f.prepare("import {test} from 'node:test';import assert from 'node:assert/strict';test('bad assertion',()=>assert.equal(1,2));");const failure=await f.run(bad).promise;assert.equal(failure.passed,false);assert.equal(failure.summary.fail,1);
 }finally{await f.close();}
});
test('C06 MXC excess output fails with a terminated supervised tree',{timeout:30000},async()=>{
 const f=fixture();try{
  const s=f.prepare("import {test} from 'node:test';test('bounded output',()=>{process.stdout.write('x'.repeat(2*1024*1024));});");
  const r=await f.run(s).promise;assert.equal(r.passed,false);assert.equal(r.outcome,'OUTPUT_LIMIT_EXCEEDED');assert.equal(r.treeTerminated,true);
 }finally{await f.close();}
});
test('C06 production adapter refuses before process creation; profiles, argv and paths cannot broaden authority',async()=>{
 const f=fixture();try{
  const s=f.prepare('');const prod=createMxcTestExecutor({projectRoot:f.root,supervisor:f.supervisor,tempBoundary:f.temps});
  assert.equal((await prod.run({runId:'run.prod',profileId:'node-test-v1',workspaceRoot:s.ws,tempDir:s.temp,expectedMinTests:1,observer:{lifecycle(){throw Error('must not launch');},chunk(){}}})).refused,'TEST_BOUNDARY_UNVERIFIED');await prod.close();
  assert.equal((await f.run(s,{profileId:'arbitrary'}).promise).refused,'PROFILE_UNKNOWN');
  assert.equal((await f.run(s,{args:['evil']}).promise).refused,'MXC_REQUEST_INVALID');
  assert.equal((await f.run(s,{workspaceRoot:f.root}).promise).refused,'MXC_PATH_UNREVIEWED');
  assert.equal((await f.run(s,{observer:undefined}).promise).refused,'TELEMETRY_UNAVAILABLE');
 }finally{await f.close();}
});
test('C06 cancel removes MXC root and descendants through the existing outer Job',{timeout:30000},async()=>{
 const f=fixture();try{
  const s=f.prepare("import {spawn} from 'node:child_process';import fs from 'node:fs';import path from 'node:path';const c=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{windowsHide:true,stdio:'ignore',env:{SystemRoot:process.env.SystemRoot,LOCALAPPDATA:process.env.TEMP}});fs.writeFileSync(path.join(process.env.CENTCOM_TEST_OUTPUT,'pids.json'),JSON.stringify([process.pid,c.pid]));console.log('TREE_READY');setInterval(()=>{},1000);");
  const h=f.run(s),file=path.join(s.temp,'pids.json');for(let n=0;n<500&&!fs.existsSync(file);n++)await new Promise(r=>setTimeout(r,20));assert.equal(fs.existsSync(file),true);
  assert.equal(await f.executor.cancel(h.runId),true);const r=await h.promise;assert.equal(r.outcome,'CANCELLED');assert.equal(r.treeTerminated,true);
  for(const pid of JSON.parse(fs.readFileSync(file)))assert.throws(()=>process.kill(pid,0));
 }finally{await f.close();}
});

test('C06 MXC fixed deadline terminates descendants while an independent concurrent run completes',{timeout:85000},async()=>{
 const f=fixture();try{
  const slow=f.prepare("import {spawn} from 'node:child_process';import fs from 'node:fs';import path from 'node:path';const c=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{windowsHide:true,stdio:'ignore'});fs.writeFileSync(path.join(process.env.CENTCOM_TEST_OUTPUT,'pids.json'),JSON.stringify([process.pid,c.pid]));setInterval(()=>{},1000);");
  const h=f.run(slow),file=path.join(slow.temp,'pids.json');for(let n=0;n<500&&!fs.existsSync(file);n++)await new Promise(r=>setTimeout(r,20));assert.equal(fs.existsSync(file),true);
  const fast=f.prepare(`import {test} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';test('independent boundary',()=>assert.throws(()=>fs.readFileSync(${JSON.stringify(file)})));`);
  const completed=await f.run(fast).promise;assert.equal(completed.passed,true,JSON.stringify(completed));assert.equal(completed.treeTerminated,true);
  const r=await h.promise;assert.equal(r.outcome,'TIMEOUT');assert.equal(r.passed,false);assert.equal(r.treeTerminated,true);
  for(const pid of JSON.parse(fs.readFileSync(file)))assert.throws(()=>process.kill(pid,0));
 }finally{await f.close();}
});
test('C06 missing/tampered native payload and invalid executable refuse before launching reviewed code',async()=>{
 const f=fixture();try{
  const fake=path.join(f.dir,'fake-project'),tools=path.join(fake,'.switchyard-dev/tools/sw087'),nodeDir=path.join(tools,'node-v24.21.0-win-x64');fs.mkdirSync(nodeDir,{recursive:true});
  const runtime=path.join(nodeDir,'node.exe');fs.writeFileSync(runtime,'invalid executable');
  const executor=createMxcTestExecutor({projectRoot:fake,supervisor:f.supervisor,syntheticWorkspaceBoundary:f.workspaces,tempBoundary:f.temps}),s=f.prepare('');
  const request={runId:'run.invalid',profileId:'node-test-v1',workspaceRoot:s.ws,tempDir:s.temp,expectedMinTests:1,observer:{lifecycle(){throw Error('unexpected launch');},chunk(){}}};
  assert.equal((await executor.run(request)).refused,'MXC_RUNTIME_INTEGRITY');
  fs.copyFileSync(path.join(f.root,'.switchyard-dev/tools/sw087/node-v24.21.0-win-x64/node.exe'),runtime);
  assert.equal((await executor.run({...request,runId:'run.missing'})).refused,'MXC_DEPENDENCY_MISSING');
  const native=path.join(tools,'sdk/package/bin/x64/mxc_ffi.dll');fs.mkdirSync(path.dirname(native),{recursive:true});fs.writeFileSync(native,'tampered native payload');
  assert.equal((await executor.run({...request,runId:'run.tampered'})).refused,'MXC_PAYLOAD_INTEGRITY');await executor.close();
 }finally{await f.close();}
});
