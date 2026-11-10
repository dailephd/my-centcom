import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';
import {SqliteLedger,sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {createMxcTestExecutor} from '../../apps/daemon/dist/runtime/mxcExecution.js';
import {MXC_PINS} from '../../apps/daemon/dist/runtime/mxcIntegrity.js';
import {createWindowsJobSupervisor} from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import {verifyBuild,buildSupervisor} from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';
export function fixture(){
 const root=fs.realpathSync.native(path.resolve(import.meta.dirname,'../..')),dir=fs.mkdtempSync(path.join(root,'.switchyard-dev/cache/sw088/adapter-'));
 const workspaces=path.join(dir,'workspaces'),temps=path.join(dir,'temps');fs.mkdirSync(workspaces);fs.mkdirSync(temps);
 let built;try{built=verifyBuild();}catch{buildSupervisor();built=verifyBuild();}
 const supervisor=createWindowsJobSupervisor({helperPath:built.helperPath,helperSha256:built.helperSha256,executionIdentity:'CALLER_TOKEN'});
 const ledger=new SqliteLedger(path.join(dir,'ledger.db')),telemetry=new ExecutionTelemetry(ledger),now=new Date().toISOString(),origin='chrome-extension://'+'a'.repeat(32);
 ledger.insertProject('project.sw088',dir,now);ledger.insertChallenge('chal.sw088',origin,sha256Hex('synthetic'),new Date(Date.now()+3600000).toISOString());
 ledger.redeemPairing({challengeId:'chal.sw088',origin,codeSha256:sha256Hex('synthetic'),nowMs:Date.now(),principalId:'prin.sw088',tokenSha256:sha256Hex('synthetic-token'),tokenExpiresAtIso:new Date(Date.now()+3600000).toISOString()});
 const executor=createMxcTestExecutor({projectRoot:root,supervisor,syntheticWorkspaceBoundary:workspaces,tempBoundary:temps});
 function prepare(code){const id=crypto.randomBytes(6).toString('hex'),ws=path.join(workspaces,id),temp=path.join(temps,id);fs.mkdirSync(ws);fs.mkdirSync(temp);fs.mkdirSync(path.join(ws,'.git'));fs.writeFileSync(path.join(ws,'package.json'),'{"type":"module"}');fs.writeFileSync(path.join(ws,'calc.test.js'),code);return{ws,temp};}
 function run(s,extra={}){
  const runId='run.sw088.'+crypto.randomBytes(8).toString('hex');ledger.reserveIntent({runId,principalId:'prin.sw088',requestId:'req.'+runId,idempotencyKey:'idem.'+runId,fingerprint:sha256Hex(runId),projectId:'project.sw088',pluginId:'plugin.test',operationId:'op.test',promptText:'synthetic',states:[{state:'CREATED',reason:'TEST'},{state:'RUNNING',reason:'TEST'}],nowIso:new Date().toISOString()});
  const h=telemetry.begin({runId,driver:'coding.test',outputProfile:null,pluginId:'plugin.test',operationId:'op.test',executableSha256:MXC_PINS.nodeSha256,manifestFingerprint:sha256Hex('node-test-v1'),config:{synthetic:true},prompt:''});
  const promise=executor.run({runId,profileId:'node-test-v1',workspaceRoot:s.ws,tempDir:s.temp,expectedMinTests:1,observer:h.observer,...extra}).then(r=>{
   const state=r.passed?'COMPLETED':'FAILED';h.finish({lifecycleState:state,observed:'refused'in r?{kind:'NOT_LAUNCHED',code:r.refused}:{kind:'FINISHED',processLaunched:true,processOutcome:r.outcome,exitCode:r.exitCode,treeTerminated:r.treeTerminated,childTokenVerified:false,stdinStatus:null,hasFinalMessage:true,unparsedLines:0}});
   ledger.applyDecision('prin.sw088',runId,undefined,new Date().toISOString(),()=>({kind:'APPLY',states:[{state,reason:'TEST_FINISHED'}]}));
   fs.writeFileSync(path.join(dir,runId+'.json'),JSON.stringify({result:r,evidence:telemetry.exportEvidence({runId},state)},null,2));return r;
  });return {runId,promise};
 }
 return {root,dir,ledger,telemetry,executor,supervisor,workspaces,temps,prepare,run,async close(){await executor.close();ledger.close();}};
}
