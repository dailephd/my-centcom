import {test} from 'node:test';
import assert from 'node:assert/strict';
import {scene} from '../fixtures/sw093Daemon.mjs';
import {WorkflowService} from '../../apps/daemon/dist/runs/workflowService.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {SqliteLedger} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {ActivityRequestSchema,ActivityResponseSchema} from '../../packages/contracts/dist/index.js';

test('SW-097 durable bounded activity is principal-scoped, cursor-replayable and sanitized across restart',()=>{
 const s=scene();
 try{
  const telemetry=new ExecutionTelemetry(s.ledger);
  const handle=telemetry.begin({runId:s.runId,driver:'scripted',outputProfile:null,pluginId:'plugin.scripted',operationId:'op.proposal',executableSha256:'a'.repeat(64),manifestFingerprint:'b'.repeat(64),config:{},prompt:'private task instruction canary'});
  handle.observer.lifecycle('PROCESS_STARTED',{pid:1234});
  handle.observer.chunk('stderr',Buffer.from('password=secret-canary-value <script>attack</script> \x1b[31m FAKE COMPLETED private task instruction canary\n'));
  handle.stage('MCP_TOOL_CALL',{status:'ALLOWED'});
  s.ledger.appendCodingEvent({at:new Date().toISOString(),runId:s.runId,subjectKind:'PROPOSAL',subjectId:s.proposalId,event:'GIT_VERIFIED',decision:'ALLOWED',detail:{token:'private-detail-canary',source:'DO NOT EXPORT'}});
  let service=new WorkflowService(s.ledger,{},{} ,()=>{throw Error('not used');},Date.now,telemetry);
  assert.throws(()=>service.activity('prin.foreign',s.runId,'0:0:0'),/NOT_FOUND/);
  const first=service.activity(s.principalId,s.runId,'0:0:0');
  assert.equal(ActivityResponseSchema.safeParse(first).success,true);
  assert.ok(first.events.some(e=>e.component==='C05'));
  assert.ok(first.events.some(e=>e.component==='C06' && e.kind==='STDERR'));
  assert.ok(first.events.some(e=>e.component==='C07' && e.kind==='GIT_VERIFIED'));
  const wire=JSON.stringify(first);
  for(const canary of ['secret-canary-value','private task instruction canary','private-detail-canary','<script>','\\u001b'])assert.equal(wire.includes(canary),false,canary);
  assert.equal(first.phase,'COMPLETED','fake process text cannot drive status');
  assert.equal(service.activity(s.principalId,s.runId,first.cursor).events.length,0,'no duplicates');
  const old=first.cursor;
  for(let i=0;i<250;i++)handle.stage('ACTIVITY_LINE',{line:i});
  const bounded=service.activity(s.principalId,s.runId,old);
  assert.ok(bounded.events.length<=80);assert.equal(bounded.truncated,true);
  assert.ok(Buffer.byteLength(JSON.stringify(bounded))<48000);
  s.ledger.close();s.ledger=new SqliteLedger(s.dbFile);
  service=new WorkflowService(s.ledger,{},{} ,()=>{throw Error('not used');});
  const replay=service.activity(s.principalId,s.runId,'0:0:0');
  assert.equal(replay.cursor,bounded.cursor);assert.ok(replay.events.some(e=>e.summary.includes('ACTIVITY_LINE')));
  assert.equal(new Set(replay.events.map(e=>e.id)).size,replay.events.length);
 }finally{s.ledger.close();}
});
test('SW-097 activity request rejects malformed, oversize cursors and unbounded subscriptions',()=>{
 for(const body of [{cursor:'x',timeoutMs:0},{cursor:'1:2:3',timeoutMs:8001},{cursor:'9'.repeat(101)+':0:0',timeoutMs:0},{cursor:'-1:0:0',timeoutMs:0}])assert.equal(ActivityRequestSchema.safeParse({schemaVersion:1,...body}).success,false);
 assert.equal(ActivityRequestSchema.safeParse({schemaVersion:1,cursor:'0:0:0',timeoutMs:8000}).success,true);
});

// Real authenticated route composition; synthetic recorded proposal, no CLI/model execution.
test('SW-097 activity transport enforces Origin/bearer/principal and responds to new durable rows',async()=>{
 const {startSecureDaemon}=await import('../../apps/daemon/dist/bootstrap/secureMain.js');
 const {assertOrInitializePrivateDataRoot}=await import('../../apps/daemon/dist/bootstrap/privateDataRoot.js');
 const fs=await import('node:fs'),path=await import('node:path'),crypto=await import('node:crypto');
 const root=fs.realpathSync.native(process.cwd()),dir=path.join(root,'.switchyard-dev/cache/sw097','http-'+crypto.randomBytes(5).toString('hex'));
 fs.mkdirSync(dir,{recursive:true});const dataRoot=path.join(root,'.switchyard-data','sw097','http-'+crypto.randomBytes(5).toString('hex'));fs.mkdirSync(path.dirname(dataRoot),{recursive:true});assertOrInitializePrivateDataRoot({projectRoot:root,dataRoot});
 const d=await startSecureDaemon({projectRoot:root,dataRoot,port:0});
 try{
  const origin='chrome-extension://'+'b'.repeat(32),inst=d.authority.createInstallation(origin),session=d.authority.issueInstallationSession(inst.installationId,inst.secret,origin);
  const s=scene({dir,ledger:d.ledger,principalId:inst.principalId,origin});
  const endpoint=`/v1/runs/${s.runId}/activity`,payload={schemaVersion:1,cursor:'0:0:0',timeoutMs:0};
  const headers={origin,authorization:'Bearer '+session.bearerToken};
  assert.equal((await d.app.inject({method:'POST',url:endpoint,headers:{origin},payload})).statusCode,401);
  assert.equal((await d.app.inject({method:'POST',url:endpoint,headers:{...headers,origin:'https://evil.invalid'},payload})).statusCode,403);
  const first=await d.app.inject({method:'POST',url:endpoint,headers,payload});assert.equal(first.statusCode,200,first.body);
  const foreign=d.authority.createInstallation('chrome-extension://'+'c'.repeat(32));const other=d.authority.issueInstallationSession(foreign.installationId,foreign.secret,foreign.extensionOrigin);
  assert.equal((await d.app.inject({method:'POST',url:endpoint,headers:{origin:foreign.extensionOrigin,authorization:'Bearer '+other.bearerToken},payload})).statusCode,404);
  const feed=first.json(),wait=d.app.inject({method:'POST',url:endpoint,headers,payload:{...payload,cursor:feed.cursor,timeoutMs:3000}});
  await new Promise(r=>setTimeout(r,150));
  d.ledger.appendCodingEvent({at:new Date().toISOString(),runId:s.runId,subjectKind:'PROPOSAL',subjectId:s.proposalId,event:'GIT_VERIFIED',decision:'ALLOWED',detail:{}});
  const next=await wait;assert.equal(next.statusCode,200);assert.ok(next.json().events.some(e=>e.kind==='GIT_VERIFIED'));
  assert.equal((await d.app.inject({method:'POST',url:endpoint,headers,payload:{...payload,timeoutMs:90000}})).statusCode,400);
  const telemetry=new ExecutionTelemetry(d.ledger);const h=telemetry.begin({runId:s.runId,driver:'scripted',outputProfile:null,pluginId:'plugin.scripted',operationId:'op.proposal',executableSha256:'a'.repeat(64),manifestFingerprint:'b'.repeat(64),config:{},prompt:''});
  for(let i=0;i<85;i++)h.stage('UNICODE_BOUND',{note:'\u{1f680}'.repeat(130)});
  const unicode=await d.app.inject({method:'POST',url:endpoint,headers,payload});assert.equal(unicode.statusCode,200);
  assert.ok(Buffer.byteLength(unicode.body)<=48000,'UTF-8 wire budget, including multibyte text');assert.equal(unicode.json().truncated,true);
  assert.equal(s.executions(),0);
 }finally{await d.close();}
});

test('SW-097 reviewed model presentation advertises strict refusal without enabling an agent or consent',async()=>{
 const {reviewedTaskPresentation}=await import('../../apps/daemon/dist/runtime/provisionedExecution.js');
 assert.equal(reviewedTaskPresentation('not-registered'),undefined);
 const codex=reviewedTaskPresentation('codex-exec-readonly-stdin');assert.equal(codex.coding,true);assert.equal(codex.strictReady,false);
});

test('SW-097 daemon lifecycle replay uses only allowlisted durable facts, never request metadata',async()=>{
 const {DiagnosticLog}=await import('../../apps/daemon/dist/storage/diagnosticLog.js');
 const fs=await import('node:fs'),path=await import('node:path'),crypto=await import('node:crypto');
 const dir=path.resolve('.switchyard-dev/cache/sw097','logs-'+crypto.randomBytes(5).toString('hex'));
 const log=new DiagnosticLog({dir});
 log.info('DAEMON','startup','DAEMON_STARTING',{meta:{token:'secret-canary'}});
 log.info('DAEMON','startup','DAEMON_LISTENING');
 log.info('AUTH','request','UNRELATED_PROJECT',{meta:{projectId:'project.foreign'}});
 log.info('DAEMON','request','REQUEST_COMPLETED');
 log.info('DAEMON','shutdown','DAEMON_STOPPING');
 log.info('DAEMON','shutdown','DAEMON_STOPPED');
 const restored=new DiagnosticLog({dir}).lifecycleHistory();
 assert.deepEqual(restored.map(e=>e.event),['DAEMON_STARTING','DAEMON_LISTENING','DAEMON_STOPPING','DAEMON_STOPPED']);
 assert.equal(JSON.stringify(restored).includes('secret-canary'),false);
 assert.equal(JSON.stringify(restored).includes('project.foreign'),false);
 assert.ok(restored.every(e=>Object.keys(e).sort().join(',')==='event,ts'));
});
