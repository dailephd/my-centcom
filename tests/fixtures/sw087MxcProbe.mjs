// Diagnostic V1 request only. Never grants production TEST or prepares the host.
import fs from 'node:fs';
import path from 'node:path';
import cp from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { pathToFileURL } from 'node:url';
import { inventory, sha } from './sw087Inventory.mjs';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
const root=fs.realpathSync.native(path.resolve(import.meta.dirname,'../..'));
const base=path.join(root,'.switchyard-dev/cache/sw087'),tools=path.join(root,'.switchyard-dev/tools/sw087');
const node=path.join(tools,'node-v24.21.0-win-x64/node.exe');
if(process.execPath.toLowerCase()!==node.toLowerCase()||process.versions.node!=='24.21.0')throw Error('PINNED_NODE_REQUIRED');
if(sha(JSON.stringify(inventory(tools)))!=='d27480614e123ad475b8259b378233d6b75bd6200f3252d61c30d9fd8be61213')throw Error('REVIEWED_TREE_MISMATCH');
// Prevent SDK discovery from invoking DISM (system logs/elevation), and force
// hidden creation plus exact executable/argument binding on its real --probe.
const nativeExec=cp.execFileSync;
cp.execSync=()=>{fs.appendFileSync(path.join(base,'discovery-restrictions.ndjson'),JSON.stringify({at:new Date().toISOString(),refused:'SDK_SHELL_DISCOVERY_NOT_AUTHORIZED'})+'\n');throw Error('SDK_SHELL_DISCOVERY_NOT_AUTHORIZED');};
cp.execFileSync=(file,args,options)=>{
  if(path.resolve(file)!==path.join(tools,'sdk/package/bin/x64/wxc-exec.exe')||JSON.stringify(args)!=='["--probe"]')throw Error('SDK_SUBPROCESS_NOT_AUTHORIZED');
  return nativeExec(file,args,{...options,windowsHide:true,shell:false,cwd:base,env:{SystemRoot:process.env.SystemRoot,TEMP:base,TMP:base}});
};
syncBuiltinESMExports();
for(const key of Object.keys(process.env))if(key.startsWith('MXC_')||key==='NODE_OPTIONS'||key==='NODE_PATH')delete process.env[key];
process.env.TEMP=base;process.env.TMP=base;
const run='run.sw087.'+Date.now(),db=path.join(base,run+'.db'),ledger=new SqliteLedger(db),telemetry=new ExecutionTelemetry(ledger),at=new Date().toISOString();
ledger.insertProject('project.sw087',base,at);const origin='chrome-extension://'+'a'.repeat(32);
ledger.insertChallenge('chal.sw087',origin,sha('synthetic'),new Date(Date.now()+3600000).toISOString());
ledger.redeemPairing({challengeId:'chal.sw087',origin,codeSha256:sha('synthetic'),nowMs:Date.now(),principalId:'prin.sw087',tokenSha256:sha('synthetic-token'),tokenExpiresAtIso:new Date(Date.now()+3600000).toISOString()});
ledger.reserveIntent({runId:run,principalId:'prin.sw087',requestId:'req.'+run,idempotencyKey:'idem.'+run,fingerprint:sha('mxc-request-probe'),projectId:'project.sw087',pluginId:'plugin.sw087',operationId:'op.probe',promptText:'synthetic request compatibility discovery',states:[{state:'CREATED',reason:'PROBE'},{state:'RUNNING',reason:'PROBE'}],nowIso:at});
const h=telemetry.begin({runId:run,driver:'windows.mxc.probe',outputProfile:null,pluginId:'plugin.sw087',operationId:'op.probe',executableSha256:sha(fs.readFileSync(path.join(tools,'sdk/package/bin/x64/mxc_ffi.dll'))),manifestFingerprint:sha(fs.readFileSync(import.meta.filename)),config:{productionAttestation:false,operation:'request-specific probe',nativeCodeReviewed:true},prompt:''});
const receipt={at,run,db,productionAttestation:false,environmentCreated:false};
const save=()=>{const bytes=JSON.stringify(receipt,null,2);fs.writeFileSync(path.join(base,run+'-request.json'),bytes);fs.writeFileSync(path.join(base,'mxc-request.json'),bytes);};save();
try {
  h.stage('PROBE_STARTED');
  const sdk=await import(pathToFileURL(path.join(tools,'sdk/package/dist/v1/index.js')).href);
  receipt.platform=sdk.getPlatformSupport();save();
  receipt.backends=sdk.getAvailableBackends();save();
  const dir=path.join(base,'probe-'+run),source=path.join(dir,'input'),out=path.join(dir,'output'),temp=path.join(dir,'temp');
  for(const p of [source,out,temp])fs.mkdirSync(p,{recursive:true});
  fs.writeFileSync(path.join(source,'input.txt'),'SW087_AUTHORIZED_INPUT');
  fs.writeFileSync(path.join(source,'probe.mjs'),"import fs from 'node:fs';import assert from 'node:assert/strict';assert.equal(fs.readFileSync(new URL('./input.txt',import.meta.url),'utf8'),'SW087_AUTHORIZED_INPUT');assert.equal(2+3,5);assert.equal([1,2,3].length,3);fs.writeFileSync(process.env.SW087_OUTPUT,'assertions=3');console.log('SW087_NODE_ASSERTIONS=3');console.error('SW087_STDERR_CAPTURE');\n");
  /** @type {import('../../.switchyard-dev/tools/sw087/sdk/package/dist/v1/index.js').ContainerRequest} */
  const request={
    command:`"${node}" --preserve-symlinks --preserve-symlinks-main "${path.join(source,'probe.mjs')}"`,containment:{type:'processcontainer',config:{capabilities:[]}},
    filesystem:{readonlyPaths:[node,source],readwritePaths:[out,temp],deniedPaths:[path.join(root,'.switchyard-data'),path.join(root,'apps'),path.join(root,'packages'),path.join(root,'.git')],clearPolicyOnExit:true},
    network:{egress:{default:'deny'},ingress:{default:'deny',hostLoopback:'deny'}},
    // Node imports USER32. Win32k initialization is reviewed here; clipboard,
    // input injection and the SDK's container UI isolation remain restricted.
    // The native pipe launch uses CREATE_NO_WINDOW independently of this flag.
    ui:{disable:!process.argv.includes('--reviewed-win32k'),clipboard:'none',allowInputInjection:false},timeoutMs:10000,workingDirectory:source,
    environment:{SystemRoot:process.env.SystemRoot,LOCALAPPDATA:temp,TEMP:temp,TMP:temp,SW087_OUTPUT:path.join(out,'result.txt')},inheritDefaultEnvironment:false,
  };
  receipt.request=request;save();
  receipt.probe=sdk.probe(request);save();
  h.stage('PROBE_FINISHED',{tier:receipt.probe.tier??'none',error:receipt.probe.error??'none'});
  receipt.launchDecision='NOT_LAUNCHED_PENDING_PROBE_REVIEW';save();
  if(process.argv.includes('--launch')){
    if(receipt.probe.tier!=='base-container'||receipt.probe.needsDaclAugmentation||receipt.probe.warnings.length||receipt.probe.error)throw Error('MXC_REQUEST_NOT_ACCEPTABLE');
    receipt.launchDecision='HARMLESS_NODE_ONLY';receipt.launchIntentAt=new Date().toISOString();save();h.stage('LAUNCH_INTENT_COMMITTED');
    const child=await sdk.spawn(request,{telemetry:{enabled:false}});
    receipt.environmentCreated=true;receipt.pid=child.id;save();h.stage('PROCESS_STARTED',{pid:child.id});
    let total=0;const streams={stdout:'',stderr:''};
    for(const [name,stream] of [['stdout',child.standardOutput],['stderr',child.standardError]])stream?.on('data',b=>{
      total+=b.length;if(total>262144){child.kill();throw Error('OUTPUT_LIMIT');}
      streams[name]+=b.toString('utf8');h.observer.chunk(name,b);
      fs.appendFileSync(path.join(base,run+'-'+name+'.txt'),b);
    });
    receipt.wait=await child.wait();receipt.streams=streams;receipt.warnings=child.warnings;receipt.outputMetadata=child.outputMetadata;save();
    receipt.output=fs.existsSync(path.join(out,'result.txt'))?fs.readFileSync(path.join(out,'result.txt'),'utf8'):null;save();
    if(receipt.wait.exitCode!==0||receipt.wait.timedOut||receipt.output!=='assertions=3'||!streams.stdout.includes('SW087_NODE_ASSERTIONS=3')||!streams.stderr.includes('SW087_STDERR_CAPTURE'))throw Error('NATIVE_NODE_ACCEPTANCE_FAILED');
  }
}catch(e){receipt.error={name:e.name,code:e.code,message:e.message};save();process.exitCode=1;}
finally{
  const observed=receipt.environmentCreated?{kind:'FINISHED',processLaunched:true,hasFinalMessage:false,unparsedLines:0,processOutcome:receipt.wait?.timedOut?'TIMED_OUT':'EXITED',exitCode:receipt.wait?.exitCode??null,treeTerminated:null,childTokenVerified:false,stdinStatus:null}:{kind:'NOT_LAUNCHED',code:receipt.error?'MXC_PROBE_FAILED':'MXC_DISCOVERY_ONLY'};
  h.finish({lifecycleState:receipt.error?'FAILED':'COMPLETED',observed,note:'Diagnostic acceptance only; no production readiness issued. Tree and token checks are independent.'});
  const state=receipt.error?'FAILED':'COMPLETED';
  ledger.applyDecision('prin.sw087',run,undefined,new Date().toISOString(),()=>({kind:'APPLY',states:[{state,reason:'DIAGNOSTIC_'+state}]}));
  fs.writeFileSync(path.join(base,run+'-evidence.json'),JSON.stringify(telemetry.exportEvidence({runId:run},receipt.error?'FAILED':'COMPLETED'),null,2));
  ledger.close();console.log(JSON.stringify(receipt,null,2));
}
