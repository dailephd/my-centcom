// Candidate acceptance, not production composition. The caller is trusted test code.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { inventory, sha } from './sw087Inventory.mjs';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { TEST_PROFILES } from '../../apps/daemon/dist/runtime/testExecution.js';
export const root=fs.realpathSync.native(path.resolve(import.meta.dirname,'../..'));
export const base=path.join(root,'.switchyard-dev/cache/sw087');
const tools=path.join(root,'.switchyard-dev/tools/sw087');
export const node=path.join(tools,'node-v24.21.0-win-x64/node.exe');
if(process.execPath.toLowerCase()!==node.toLowerCase()||process.versions.node!=='24.21.0')throw Error('PINNED_NODE_REQUIRED');
if(sha(JSON.stringify(inventory(tools)))!=='d27480614e123ad475b8259b378233d6b75bd6200f3252d61c30d9fd8be61213')throw Error('REVIEWED_TREE_MISMATCH');
for(const key of Object.keys(process.env))if(key.startsWith('MXC_')||key==='NODE_OPTIONS'||key==='NODE_PATH')delete process.env[key];
process.env.TEMP=base;process.env.TMP=base;
const sdk=await import(pathToFileURL(path.join(tools,'sdk/package/dist/v1/index.js')).href);
const ledger=new SqliteLedger(path.join(base,'attacks-'+crypto.randomBytes(5).toString('hex')+'.db'));
const telemetry=new ExecutionTelemetry(ledger),at=new Date().toISOString(),origin='chrome-extension://'+'a'.repeat(32);
ledger.insertProject('project.sw087',base,at);ledger.insertChallenge('chal.sw087',origin,sha('synthetic'),new Date(Date.now()+3600000).toISOString());
ledger.redeemPairing({challengeId:'chal.sw087',origin,codeSha256:sha('synthetic'),nowMs:Date.now(),principalId:'prin.sw087',tokenSha256:sha('synthetic-token'),tokenExpiresAtIso:new Date(Date.now()+3600000).toISOString()});
export function slot(name){
 const dir=fs.mkdtempSync(path.join(base,name+'-')),source=path.join(dir,'source'),output=path.join(dir,'output'),temp=path.join(dir,'temp');
 for(const p of [source,output,temp])fs.mkdirSync(p);return {dir,source,output,temp};
}
export async function launch(s,script,{timeoutMs=10000,nodeTestProfile=false}={}){
 const runId='run.sw087.'+crypto.randomBytes(8).toString('hex');
 const command=nodeTestProfile?`"${node}" `+TEST_PROFILES['node-test-v1'].args.join(' '):`"${node}" --preserve-symlinks --preserve-symlinks-main "${path.join(s.source,script)}"`;
 const request={command,containment:{type:'processcontainer',config:{capabilities:[]}},
 filesystem:{readonlyPaths:[node,s.source],readwritePaths:[s.output,s.temp],deniedPaths:[path.join(root,'.switchyard-data'),path.join(root,'apps'),path.join(root,'packages'),path.join(root,'.git')],clearPolicyOnExit:true},
 network:{egress:{default:'deny'},ingress:{default:'deny',hostLoopback:'deny'}},ui:{disable:false,clipboard:'none',allowInputInjection:false},timeoutMs,workingDirectory:s.source,
 environment:{SystemRoot:process.env.SystemRoot,LOCALAPPDATA:s.temp,TEMP:s.temp,TMP:s.temp,SW087_OUTPUT:s.output},inheritDefaultEnvironment:false};
 const probe=sdk.probe(request);if(probe.tier!=='base-container'||probe.needsDaclAugmentation||probe.warnings.length||probe.error)throw Error('MXC_POLICY_REFUSED');
 const now=new Date().toISOString();ledger.reserveIntent({runId,principalId:'prin.sw087',requestId:'req.'+runId,idempotencyKey:'idem.'+runId,fingerprint:sha(JSON.stringify(request)),projectId:'project.sw087',pluginId:'plugin.sw087',operationId:'op.attack',promptText:'synthetic acceptance',states:[{state:'CREATED',reason:'PROBE'},{state:'RUNNING',reason:'PROBE'}],nowIso:now});
 const h=telemetry.begin({runId,driver:'windows.mxc.probe',outputProfile:null,pluginId:'plugin.sw087',operationId:'op.attack',executableSha256:sha(fs.readFileSync(node)),manifestFingerprint:sha(JSON.stringify(request)),config:{productionAttestation:false,tier:probe.tier,timeoutMs},prompt:''});
 const result={runId,request,probe,launchIntentAt:now,inputFiles:inventory(s.source)};
 const save=()=>fs.writeFileSync(path.join(s.dir,runId+'.json'),JSON.stringify(result,null,2));save();
 let child;try{
  child=await sdk.spawn(request,{telemetry:{enabled:false}});result.pid=child.id;result.stdout='';result.stderr='';save();h.stage('PROCESS_STARTED',{pid:child.id});
  let bytes=0;
  for(const [name,stream] of [['stdout',child.standardOutput],['stderr',child.standardError]])stream?.on('data',b=>{
   bytes+=b.length;if(bytes>1048576){child.kill();return;}result[name]+=b.toString('utf8');h.observer.chunk(name,b);fs.appendFileSync(path.join(s.dir,runId+'-'+name+'.txt'),b);
  });
  const promise=child.wait().then(wait=>{result.wait=wait;result.warnings=child.warnings;result.outputMetadata=child.outputMetadata;return result;}).catch(e=>{result.error={code:e.code,message:e.message};throw e;}).finally(()=>{
   save();const failed=result.error||result.wait?.exitCode!==0,state=result.cancelRequestedAt?'CANCELLED':failed?'FAILED':'COMPLETED';
   h.finish({lifecycleState:state,observed:{kind:'FINISHED',processLaunched:true,hasFinalMessage:false,unparsedLines:0,processOutcome:result.cancelRequestedAt?'CANCELLED':result.wait?.timedOut?'TIMED_OUT':'EXITED',exitCode:result.wait?.exitCode??null,treeTerminated:null,childTokenVerified:false,stdinStatus:null},note:'Native SDK free completed; independent tree/identity checks are separate.'});
   ledger.applyDecision('prin.sw087',runId,undefined,new Date().toISOString(),()=>({kind:'APPLY',states:[{state,reason:'DIAGNOSTIC_'+state}]}));
   fs.writeFileSync(path.join(s.dir,runId+'-evidence.json'),JSON.stringify(telemetry.exportEvidence({runId},state),null,2));
  });return {promise,kill:()=>{result.cancelRequestedAt=new Date().toISOString();save();h.stage('CANCEL_REQUESTED');child.kill();},result};
 }catch(e){result.error={code:e.code,message:e.message};save();h.finish({lifecycleState:'FAILED',observed:{kind:'NOT_LAUNCHED',code:'MXC_LAUNCH_FAILED'}});ledger.applyDecision('prin.sw087',runId,undefined,new Date().toISOString(),()=>({kind:'APPLY',states:[{state:'FAILED',reason:'MXC_LAUNCH_FAILED'}]}));throw e;}
}
export function close(){ledger.close();}
