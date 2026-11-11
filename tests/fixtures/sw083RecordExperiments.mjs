import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {SqliteLedger,sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {redactText} from '../../apps/daemon/dist/runtime/evidenceRedaction.js';
const root=fs.realpathSync.native(process.cwd()),base=path.join(root,'.switchyard-dev/cache/sw083');
const db=path.join(base,'observations-'+crypto.randomBytes(5).toString('hex')+'.db'),ledger=new SqliteLedger(db),telemetry=new ExecutionTelemetry(ledger),at=new Date().toISOString(),origin='chrome-extension://'+'a'.repeat(32);
ledger.insertProject('project.experiments',base,at);ledger.insertChallenge('chal.experiments',origin,sha256Hex('synthetic'),new Date(Date.now()+60000).toISOString());
ledger.redeemPairing({challengeId:'chal.experiments',origin,codeSha256:sha256Hex('synthetic'),nowMs:Date.now(),principalId:'prin.experiments',tokenSha256:sha256Hex('synthetic-token'),tokenExpiresAtIso:new Date(Date.now()+60000).toISOString()});
const compiler=path.join(process.env.SystemRoot,'Microsoft.NET/Framework64/v4.0.30319/csc.exe'),manifest={capturedAt:at,productionReadiness:false,database:db,compilerSha256:sha256Hex(fs.readFileSync(compiler)),baselineSupervisorSha256:sha256Hex(fs.readFileSync(path.join(root,'apps/daemon/src/runtime/windows/supervisorMain.cs'))),cases:[]};
try{telemetry.assertWritable();for(const name of ['unique-staged','unique-logon','private-winsta','appcontainer']){
 const dir=path.join(base,'candidates',name),resultFile=path.join(dir,name==='private-winsta'?'private-winsta-result.json':'result.json');
 const data=JSON.parse(fs.readFileSync(resultFile,'utf8')),frames=data.frames,created=frames.some(f=>f.type==='S'),exit=frames.find(f=>f.type==='X'),failure=frames.find(f=>f.type==='F'),tree=frames.find(f=>f.type==='T'),code=exit?Number(/exitCode=(\d+)/.exec(exit.text)?.[1]):null,runId='run.experiment.'+crypto.randomBytes(8).toString('hex');
 ledger.reserveIntent({runId,principalId:'prin.experiments',requestId:'req.'+runId,idempotencyKey:'idem.'+runId,fingerprint:sha256Hex(name),projectId:'project.experiments',pluginId:'plugin.experiment',operationId:'op.capture',promptText:'Import retained Windows isolation experiment facts',states:[{state:'CREATED',reason:'RETAINED_EXPERIMENT_IMPORT'},{state:'RUNNING',reason:'RETAINED_EXPERIMENT_IMPORT'}],nowIso:at});
 const sourceSha256=sha256Hex(fs.readFileSync(path.join(dir,'supervisor.cs'))),helperSha256=sha256Hex(fs.readFileSync(path.join(dir,'supervisor.exe')));
 const handle=telemetry.begin({runId,driver:'windows.isolation.experiment',outputProfile:null,pluginId:'plugin.experiment',operationId:'op.capture',executableSha256:helperSha256,manifestFingerprint:sourceSha256,config:{case:name,retainedEvidenceImport:true,productionAttestation:false,compilerSha256:manifest.compilerSha256},prompt:''});
 for(const frame of frames)ledger.appendExecutionEvidence(runId,{ts:at,kind:'NOTE',data:redactText('RETAINED_NATIVE_FRAME '+frame.type+' '+frame.text,{max:1000}).text,truncated:false});
 handle.finish({lifecycleState:'FAILED',observed:created?{kind:'FINISHED',processLaunched:true,processOutcome:'EXITED',exitCode:code,treeTerminated:tree?.text.includes('allGone=1')??false,childTokenVerified:false,hasFinalMessage:false,unparsedLines:0,stdinStatus:null}:{kind:'NOT_LAUNCHED',code:'ISOLATION_SETUP_FAILED'}});
 ledger.applyDecision('prin.experiments',runId,undefined,at,()=>({kind:'APPLY',states:[{state:'FAILED',reason:'NO_VERIFIED_ISOLATION'}]}));
 const record={name,runId,created,exitCode:code,failure:failure?.text??null,assertionsRan:false,sourceSha256,helperSha256};manifest.cases.push(record);
 fs.writeFileSync(path.join(dir,'durable-evidence.json'),JSON.stringify(telemetry.exportEvidence({runId},'FAILED'),null,2));
}fs.writeFileSync(path.join(base,'experiment-manifest.json'),JSON.stringify(manifest,null,2));console.log(JSON.stringify(manifest));}finally{ledger.close();}
