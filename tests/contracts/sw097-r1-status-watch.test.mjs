import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';
import {describeObservedProcess,WorkflowReadRequestV1Schema} from '../../packages/contracts/dist/index.js';
import {startSecureDaemon} from '../../apps/daemon/dist/bootstrap/secureMain.js';
import {assertOrInitializePrivateDataRoot} from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';
import {scene} from '../fixtures/sw093Daemon.mjs';
import {lazySealer} from '../../apps/daemon/dist/storage/protectedSecrets.js';
const event=(summary,status='OBSERVED',kind='LIFECYCLE')=>({component:'C06',kind,summary,status});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

test('SW-097-R1 all supervised process outcomes use host facts, never categories, fake stdout or task success',()=>{
 for(const [outcome,code,signal,text] of [
  ['EXITED',0,'null','Completed - exit code 0'],['EXITED',7,'null','Failed - exit code 7'],
  ['EXITED','null','SIGTERM','Terminated - signal SIGTERM'],['EXITED','null','null','Exited - code unavailable'],
  ['TIMEOUT','null','null','Timed out'],['CANCELLED',1,'null','Cancelled - exit code 1'],
  ['SPAWN_FAILED','null','null','Launch failed'],['OUTPUT_LIMIT_EXCEEDED','null','null','Output limit exceeded'],
  ['SUPERVISION_FAILED','null','null','Supervision failed']]){
  const result=describeObservedProcess([event(`HOST_SETTLED outcome=${outcome} exitCode=${code} signal=${signal}`)],'COMPLETED');
  assert.deepEqual(result,{text,evidence:'OBSERVED'});
 }
 assert.equal(describeObservedProcess([event('PROCESS_EXITED code=0 signal=null')],'FAILED').text,'Completed - exit code 0','process exit is distinct from task success');
 for(const status of ['RECONSTRUCTED','STALE','UNKNOWN'])assert.equal(describeObservedProcess([event('PROCESS_EXITED code=2 signal=null',status)]).evidence,status);
 assert.match(describeObservedProcess([event('HOST_SETTLED outcome=EXITED exitCode=0 signal=null','OBSERVED','STDOUT')],'COMPLETED').text,/Unknown/);
 assert.equal(describeObservedProcess([event('PROCESS_SPAWNED')],'RUNNING').text,'Running - process observed');
 assert.equal(describeObservedProcess([], 'CANCEL_REQUESTED').text,'Cancellation requested - process outcome pending');
 assert.equal(describeObservedProcess([event('FAILED_NOT_LAUNCHED')],'FAILED').text,'Launch failed - process not started');
 for(const state of ['COMPLETED','FAILED','CANCELLED','UNKNOWN'])assert.equal(describeObservedProcess([],state).evidence,'UNKNOWN');
 assert.match(describeObservedProcess([],'CREATED').text,/Not started/);
});

test('SW-097-R1 real HTTP conditional wait: idle liveness, no-run history, wake on durable change, replay and revocation',async()=>{
 const root=fs.realpathSync.native(process.cwd()),id=crypto.randomBytes(5).toString('hex');
 const dir=path.join(root,'.switchyard-dev/cache','sw097-r1-http-'+id);fs.mkdirSync(dir,{recursive:true});
 const dataRoot=path.join(root,'.switchyard-data/sw097-r1','http-'+id);fs.mkdirSync(path.dirname(dataRoot),{recursive:true});assertOrInitializePrivateDataRoot({projectRoot:root,dataRoot});
 const d=await startSecureDaemon({projectRoot:root,dataRoot,port:0});
 try{
  const origin='chrome-extension://'+'a'.repeat(32),i=d.authority.createInstallation(origin),session=d.authority.issueInstallationSession(i.installationId,i.secret,origin);
  const headers={origin,authorization:'Bearer '+session.bearerToken,'content-type':'application/json'};
  const post=(endpoint,body,over={})=>fetch(d.url+endpoint,{method:'POST',headers:{...headers,...over},body:JSON.stringify(body)});
  const current=await(await post('/v1/workflow/current',{schemaVersion:1})).json();assert.equal(current.run,null);assert.match(current.daemonVersion,/sw097-r1/);
  const watch={schemaVersion:1,watchOnly:true,sinceRevision:current.revision,timeoutMs:750};
  const start=Date.now(),unchanged=await post('/v1/workflow/current',watch),text=await unchanged.text();
  assert.ok(Date.now()-start>=700,'a consumed POST request must not be mistaken for a disconnected response');
  assert.ok(Buffer.byteLength(text)<400);assert.equal(JSON.parse(text).changed,false);assert.equal(JSON.parse(text).revision,current.revision);
  assert.equal((await post('/v1/workflow/current',watch,{authorization:''})).status,401);
  assert.equal((await post('/v1/workflow/current',watch,{origin:'https://evil.invalid'})).status,403);
  const s=scene({dir,ledger:d.ledger,principalId:i.principalId,origin});
  const idle=await(await post('/v1/workflow/current',{schemaVersion:1})).json();
  const pending=post('/v1/workflow/current',{...watch,sinceRevision:idle.revision,timeoutMs:3000});await sleep(180);
  const task='Recorded non-executing fixture',captureId='cap.'+crypto.randomBytes(16).toString('hex'),at=new Date().toISOString();
  d.ledger.storeCapture({captureId,principalId:i.principalId,sha256:crypto.createHash('sha256').update(task).digest('hex'),bytes:Buffer.byteLength(task),sealed:lazySealer(dataRoot)().seal({text:task,binding:{tabId:1,windowId:1,frameId:0,documentId:'R1DOC',nonce:'r1nonce',sourceUrl:'https://chatgpt.com/c/r1'},fidelity:'PASTED_PLAIN_TEXT',lineEndingsNormalized:0}),createdAt:at,expiresAt:new Date(Date.now()+1800000).toISOString()});d.ledger.bindCaptureRun(i.principalId,captureId,s.runId,'RUN_CLICK');
  const changed=await(await pending).json();assert.equal(changed.changed,true);assert.notEqual(changed.revision,current.revision);
  const snapshot=await(await post('/v1/workflow/current',{schemaVersion:1})).json();assert.equal(snapshot.run.runId,s.runId);
  const endpoint='/v1/runs/'+s.runId+'/activity',initial=await(await post(endpoint,{schemaVersion:1,cursor:'0:0:0',timeoutMs:0})).json();
  const waitStart=Date.now(),same=await(await post(endpoint,{schemaVersion:1,cursor:initial.cursor,timeoutMs:750})).json();
  assert.ok(Date.now()-waitStart>=700);assert.equal(same.cursor,initial.cursor);assert.equal(same.events.filter(e=>!e.id.startsWith('D:')).length,0);
  const watchRows=post('/v1/workflow/current',{...watch,sinceRevision:snapshot.revision,timeoutMs:3000});await sleep(150);
  d.ledger.appendCodingEvent({at:new Date().toISOString(),runId:s.runId,subjectKind:'PROPOSAL',subjectId:s.proposalId,event:'GIT_VERIFIED',decision:'ALLOWED',detail:{}});
  assert.equal((await(await watchRows).json()).changed,true,'same lifecycle with new activity still wakes');
  const replay=await(await post(endpoint,{schemaVersion:1,cursor:initial.cursor,timeoutMs:0})).json();assert.ok(replay.events.some(e=>e.kind==='GIT_VERIFIED'));
  const now=await(await post('/v1/workflow/current',{schemaVersion:1})).json();const revokeWait=post('/v1/workflow/current',{...watch,sinceRevision:now.revision,timeoutMs:3000});await sleep(150);
  d.authority.revokeInstallation(i.installationId);assert.equal((await revokeWait).status,401,'authorization remains enforced during a wait');assert.equal(s.executions(),0);
 }finally{await d.close();}
});

test('SW-097-R1 conditional request remains bounded and strict',()=>{
 for(const body of [{timeoutMs:25001},{sinceRevision:'x'},{watchOnly:false},{extra:true}])assert.equal(WorkflowReadRequestV1Schema.safeParse({schemaVersion:1,...body}).success,false);
});
