import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync,writeFileSync,linkSync,symlinkSync,unlinkSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import * as store from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {classifyOutcome} from '../../apps/daemon/dist/runs/runExecutor.js';
import {HelperProtocolDecoder,encodeFrame} from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import {validateFiniteArguments} from '../../apps/daemon/dist/plugins/registry/installedCliQualification.js';
import {decideFiniteCliSnapshot,decideReturnSnapshot} from '../../apps/daemon/dist/artifacts/returnSnapshots.js';
import {observeGeneratedIndex,observeProjectSource,assertInstalledIndexSource} from '../../apps/daemon/dist/context/projectViewService.js';
import {InstalledCliReviewRequestSchema,GatewayInputs,GatewayCatalogEntrySchema} from '../../packages/contracts/dist/index.js';

const root=resolve('.switchyard-dev/cache/sw111-r1',randomUUID());mkdirSync(root,{recursive:true});
const finished={kind:'FINISHED',processOutcome:'EXITED',processLaunched:true,exitCode:0,treeTerminated:true,childTokenVerified:false,observedExecutionIdentity:'CALLER_TOKEN',callerTokenVerified:true,supervisionProtocol:'OK',stdinStatus:'NOT_REQUESTED',outputValidated:true};
const last=(o,identity)=>classifyOutcome('STARTING',o,identity).hops.at(-1).state;
test('RSP-001 selected caller proof never substitutes for restricted proof or falls back',()=>{
 assert.equal(last(finished,'CALLER_TOKEN'),'COMPLETED');assert.equal(last(finished),'UNKNOWN');
 for(const changed of [{observedExecutionIdentity:null},{observedExecutionIdentity:'RESTRICTED_LOW_INTEGRITY'},{callerTokenVerified:false},{childTokenVerified:true},{treeTerminated:null},{supervisionProtocol:'VIOLATION'}])assert.equal(last({...finished,...changed},'CALLER_TOKEN'),'UNKNOWN');
 const restricted={...finished,observedExecutionIdentity:'RESTRICTED_LOW_INTEGRITY',callerTokenVerified:false,childTokenVerified:true};assert.equal(last(restricted),'COMPLETED');assert.equal(last(restricted,'CALLER_TOKEN'),'UNKNOWN');
 assert.equal(last({...finished,processOutcome:'ACTION_EFFECTS_UNCERTAIN'},'CALLER_TOKEN'),'UNKNOWN');assert.equal(last({...finished,processOutcome:'INVALID_OUTPUT'},'CALLER_TOKEN'),'FAILED');
 assert.equal(last({...finished,processOutcome:'TIMEOUT',effectsUncertain:true},'CALLER_TOKEN'),'UNKNOWN');assert.equal(last({...finished,processOutcome:'EXITED',outputValidated:false},'CALLER_TOKEN'),'FAILED');assert.equal(last({...finished,effectsUncertain:true},'CALLER_TOKEN'),'UNKNOWN');
});
test('RSP-001 native J identity observation has strict profile/order and clears proof on protocol violation',()=>{
 const make=identity=>new HelperProtocolDecoder({started(){},data(){},control(){},violation(){}},identity);
 const frame=(d,t,p)=>d.feed(encodeFrame(t,Buffer.from(p)));
 const h=d=>frame(d,'H','digestPrecheck=1\nshareMode=read-only\n'),j=d=>frame(d,'J','identity=CALLER_TOKEN\ntokenType=primary\ncallerTokenVerified=1\n');
 const c=make('CALLER_TOKEN');h(c);j(c);assert.equal(c.ev.observedExecutionIdentity,'CALLER_TOKEN');assert.equal(c.ev.callerTokenVerified,true);assert.equal(c.ev.childTokenVerified,false);j(c);assert.equal(c.ev.protocol,'VIOLATION');assert.equal(c.ev.callerTokenVerified,false);assert.equal(c.ev.observedExecutionIdentity,null);
 const r=make('RESTRICTED_LOW_INTEGRITY');h(r);j(r);assert.equal(r.ev.protocol,'VIOLATION');assert.equal(r.ev.childTokenVerified,false);
 const early=make('CALLER_TOKEN');j(early);assert.equal(early.ev.protocol,'VIOLATION');
});
test('RSP-003 v16 populated history migrates without relabeling identities or weakening immutable/FK evidence',()=>{
 const path=join(root,'historical.db'),db=new DatabaseSync(path);db.exec('PRAGMA foreign_keys=OFF');db.exec(store.SCHEMA_V1_SQL);
 for(let v=2;v<=16;v++)db.exec(store['MIGRATION_V'+v+'_SQL']);
 db.exec("INSERT INTO projects(project_id,canonical_root,created_at) VALUES('project.old','C:\\fixture','2026-01-01T00:00:00.000Z')");
 // Historical foreign-key subjects and digest-only identity remain intact.
 db.exec("INSERT INTO principals(principal_id,enabled,kind,exact_origin,token_sha256,token_expires_at) VALUES('principal.old',1,'chrome','chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','2099-01-01T00:00:00.000Z')");
 db.exec("INSERT INTO run_intents(run_id,principal_id,request_id,idempotency_key,request_fingerprint,project_id,plugin_id,operation_id,prompt_text,lifecycle_state,created_at,updated_at) VALUES('run.old','principal.old','req.old','idem.old','"+'a'.repeat(64)+"','project.old','plugin.old','op.old','old','COMPLETED','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')");
 db.prepare("INSERT INTO run_launches(run_id,authorization_grant_id,manifest_fingerprint,executable_sha256,execution_identity,security_tier,committed_at) VALUES(?,?,?,?,?,?,?)").run('run.old','grant.old','b'.repeat(64),'c'.repeat(64),'RESTRICTED_LOW_INTEGRITY','PATH_CHECKS_ONLY','2026-01-01T00:00:00.000Z');
 db.exec("INSERT INTO run_outcomes(run_id,process_outcome,process_launched,exit_code,tree_terminated,child_token_verified,validation_status,cancellation_racing,recorded_at) VALUES('run.old','EXITED',1,0,1,1,'NOT_VERIFIED',0,'2026-01-01T00:00:00.000Z')");
 db.exec('PRAGMA user_version=16');db.close();
 const migrated=new store.SqliteLedger(path);assert.equal(migrated.getRunEvidence('run.old').launch.executionIdentity,'RESTRICTED_LOW_INTEGRITY');assert.equal(migrated.getRunEvidence('run.old').launch.executionProfile,'RESTRICTED_CLI');assert.equal(migrated.getRunEvidence('run.old').launch.consentBindingJson,undefined);assert.equal(migrated.getRunEvidence('run.old').outcome.observedExecutionIdentity,'RESTRICTED_LOW_INTEGRITY');assert.equal(migrated.getRunEvidence('run.old').outcome.callerTokenVerified,false);assert.equal(migrated.getRunEvidence('run.old').outcome.outputValidated,undefined);migrated.close();
 const raw=new DatabaseSync(path);assert.equal(raw.prepare('PRAGMA user_version').get().user_version,17);assert.deepEqual(raw.prepare('PRAGMA foreign_key_check').all(),[]);
 assert.throws(()=>raw.prepare("UPDATE run_launches SET execution_identity='CALLER_TOKEN' WHERE run_id='run.old'").run(),/CHECK/);raw.close();
});
test('RSP-004 generated output junctions/hardlinks and source aliases refuse without ACL changes',()=>{
 const project=join(root,'containment'),outside=join(root,'sibling-output');mkdirSync(join(project,'src'),{recursive:true});mkdirSync(outside);writeFileSync(join(project,'src/test.ts'),'export const test = 1;\n');
 const output=join(project,'.my-dev-kit');symlinkSync(outside,output,'junction');assert.throws(()=>observeGeneratedIndex(project),/INDEX_ALIAS_REFUSED/);rmSync(output);mkdirSync(output);linkSync(join(project,'src/test.ts'),join(output,'linked.txt'));assert.throws(()=>observeGeneratedIndex(project),/INDEX_BOUNDS/);assert.throws(()=>observeProjectSource(project),/SOURCE_OBSERVATION_BOUNDS/);unlinkSync(join(output,'linked.txt'));assert.ok(observeProjectSource(project).files.some(f=>f.rel==='src/test.ts'));
});
test('RSP-004 raw index admission refuses hidden/unsupported inputs independently of disclosure filtering',()=>{
 const project=join(root,'raw-source');mkdirSync(join(project,'src'),{recursive:true});writeFileSync(join(project,'src/safe.ts'),'export const safe = 1;\n');writeFileSync(join(project,'src/types.d.ts'),'export declare const typed: number;\n');assert.doesNotThrow(()=>assertInstalledIndexSource(project,'src'));
 for(const name of ['.env.py','payload.py','payload.mjs','payload.cs']){writeFileSync(join(project,'src',name),'// refusal fixture; never executed\n');if(name==='.env.py')assert.equal(observeProjectSource(project).files.some(f=>f.rel.endsWith('.env.py')),false,'disclosure filtering is not admission');assert.throws(()=>assertInstalledIndexSource(project,'src'),/INDEX_SOURCE_/);unlinkSync(join(project,'src',name));}
 assert.throws(()=>assertInstalledIndexSource(project,'../src'),/INDEX_SOURCE_POLICY_REFUSED/);
});
test('RSP-004 finite scalar contracts reject unknown schema dialects, unsafe shapes and misplaced scope data',()=>{
 const s={type:'object',additionalProperties:false,properties:{mode:{type:'string',enum:['safe']},count:{type:'integer',minimum:1,maximum:3}},required:['mode','count']};
 assert.deepEqual(validateFiniteArguments(s,{mode:'safe',count:2}),{count:2,mode:'safe'});
 for(const input of [{mode:'other',count:1},{mode:'safe',count:4},{mode:'safe',count:1,argv:'evil'},{mode:'safe\0',count:1},{mode:'safe'}])assert.throws(()=>validateFiniteArguments(s,input));
 assert.throws(()=>validateFiniteArguments({...s,anyOf:[]},{mode:'safe',count:2}));
 const query={type:'object',additionalProperties:false,properties:{query:{type:'string',maxLength:256}},required:['query']};
 for(const value of ['-x','safe;cmd','safe|cmd','$(cmd)','safe`cmd','safe>file'])assert.throws(()=>validateFiniteArguments(query,{query:value}),'unsafe operand refused before reservation: '+value);
 assert.equal(InstalledCliReviewRequestSchema.safeParse({schemaVersion:1,action:'approve-action',principalId:'remote.'+'a'.repeat(64),runId:'run.x',fingerprint:'f'.repeat(64),acknowledged:true,approvalCode:'forged'}).success,false);
 const input={schemaVersion:1,project_id:'project.x',tool_id:'plugin.x',operation_id:'op.x',arguments:{},request_id:'req.x'};
 for(const key of ['approval','executionProfile','cwd','executable','environment','argv'])assert.equal(GatewayInputs.run_action.safeParse({...input,[key]:'forged'}).success,false);
});
test('RSP-007 finite snapshots require observed caller completion and do not widen Chrome return policy',()=>{
 const text=JSON.stringify({status:'ok'}),ev={launch:{executionProfile:'TRUSTED_INSTALLED_CLI_CALLER',executionIdentity:'CALLER_TOKEN',consentBindingJson:'{}'},outcome:{...finished,cancellationRacing:false},outputEvents:[{eventKind:'stdout_chunk',payload:{text,truncated:false}}]};
 assert.equal(decideFiniteCliSnapshot('run.x','COMPLETED',ev).kind,'SNAPSHOT');assert.equal(decideReturnSnapshot('run.x','COMPLETED',ev).kind,'REFUSE');
 for(const change of [{callerTokenVerified:false},{outputValidated:false},{treeTerminated:null},{childTokenVerified:true},{cancellationRacing:true}])assert.equal(decideFiniteCliSnapshot('run.x','COMPLETED',{...ev,outcome:{...ev.outcome,...change}}).kind,'REFUSE');
 assert.equal(decideFiniteCliSnapshot('run.x','UNKNOWN',ev).kind,'REFUSE');
});
