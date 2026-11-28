import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {SqliteLedger,sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {InstalledCliRegistrations} from '../../apps/daemon/dist/plugins/registry/installedCliRegistration.js';
import {inspectInstalledDependencies} from '../../apps/daemon/dist/plugins/registry/installedCliQualification.js';
import {InstalledCliAuthority,INSTALLED_CLI_WARNING_VERSION} from '../../apps/daemon/dist/projects/installedCliAuthority.js';
import {DurableIntentCoordinator,validatedPath} from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import {createOAuthTokenVerifier} from '../../apps/daemon/dist/projects/oauthTokenVerifier.js';
import {RemoteCliExecution} from '../../apps/daemon/dist/runs/remoteCliExecution.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';

const pkg=resolve('.my-dev-kit-workflow/tools/full/mdk-1.15.0-orch-1.7.0/node_modules/@dailephd/my-dev-kit');
async function setup(){
 const root=resolve('.switchyard-dev/cache/sw111-r1',randomUUID());mkdirSync(root,{recursive:true});const ledger=new SqliteLedger(join(root,'authority.db'));let clock=Date.now();
 ledger.insertProject('project.a',root,new Date(clock).toISOString());ledger.insertChallenge('chal.a','chrome-extension://'+'a'.repeat(32),sha256Hex('code'),new Date(clock+600000).toISOString());assert.equal(ledger.redeemPairing({challengeId:'chal.a',origin:'chrome-extension://'+'a'.repeat(32),codeSha256:sha256Hex('code'),nowMs:clock,principalId:'prin.a',tokenSha256:sha256Hex(randomUUID()),tokenExpiresAtIso:new Date(clock+3600000).toISOString()}),'OK');
 const principal=ledger.remotePrincipal('https://issuer.example.invalid','subject',0),other=ledger.remotePrincipal('https://issuer.example.invalid','other',0),installed=new InstalledCliRegistrations(ledger),r=await installed.discover({packageRoot:pkg,executablePath:process.execPath,projectId:'project.a',ownerPrincipalId:'prin.a'});await installed.decide('prin.a',r.toolId,'review');
 const authority=new InstalledCliAuthority(ledger,installed,()=>clock),base={principalId:principal.principalId,projectId:'project.a',pluginId:r.toolId,operationId:'op.mdk.search',effectClass:'read',expiresAt:new Date(clock+600000).toISOString(),warningVersion:INSTALLED_CLI_WARNING_VERSION,outputDirectory:join(root,'.my-dev-kit')};
 const context={principalId:principal.principalId,issuer:'https://issuer.example.invalid',subject:'subject',audience:'https://gateway.example.invalid/mcp',expiresAt:clock+3600000,scopes:['centcom:run_read','centcom:run_action'],epoch:0,revocationChecked:true};
 return {root,ledger,installed,authority,base,context,other,now:()=>clock,advance:ms=>clock+=ms,qualify:async()=>{const closure=inspectInstalledDependencies(pkg);await installed.qualify(r.toolId,{sha256:'a'.repeat(64),dependencyDigest:closure.digest,operations:installed.registry.get(r.toolId).operations.map(o=>o.operationId)});await installed.decide('prin.a',r.toolId,'enable');}};
}
test('RSP-002 READ/ACTION/profile/principal/epoch consent is exact, revocable, expiring and audited',{timeout:60000},async()=>{
 const f=await setup();try{
  await assert.rejects(f.authority.grantTrusted('prin.a',f.base),'registration alone grants no caller authority');await f.qualify();
  for(const changed of [{effectClass:'write_project'},{warningVersion:'old'},{outputDirectory:join(f.root,'elsewhere')},{principalId:'prin.a'},{expiresAt:new Date(f.now()+600001).toISOString()}])await assert.rejects(f.authority.grantTrusted('prin.a',{...f.base,...changed}));
  await assert.rejects(f.authority.grantTrusted('prin.other',f.base));
  const grant=await f.authority.grantTrusted('prin.a',f.base),binding=JSON.parse(f.ledger.getTrustedGrantScope(grant).scopeJson);assert.equal(binding.profile,'TRUSTED_INSTALLED_CLI_CALLER');assert.equal(binding.executionIdentity,'CALLER_TOKEN');assert.equal(binding.effectClass,'read');assert.equal(binding.epoch,0);assert.ok(binding.executableSha256&&binding.dependencyDigest&&binding.qualificationEvidence);
  assert.ok(f.authority.admit(f.context,'project.a','plugin.my-dev-kit','op.mdk.search','read'));assert.ok(f.authority.authorizeLaunch(f.context.principalId,'project.a','plugin.my-dev-kit','op.mdk.search'));
  for(const [p,j,t,o,k] of [[{...f.context,principalId:f.other.principalId},'project.a','plugin.my-dev-kit','op.mdk.search','read'],[f.context,'project.other','plugin.my-dev-kit','op.mdk.search','read'],[f.context,'project.a','plugin.other','op.mdk.search','read'],[f.context,'project.a','plugin.my-dev-kit','op.mdk.source','read'],[f.context,'project.a','plugin.my-dev-kit','op.mdk.search','action'],[{...f.context,scopes:['centcom:catalog']},'project.a','plugin.my-dev-kit','op.mdk.search','read']])assert.throws(()=>f.authority.admit(p,j,t,o,k));
  f.ledger.revokeGrant(grant);assert.equal(f.authority.authorizeLaunch(f.context.principalId,'project.a','plugin.my-dev-kit','op.mdk.search'),undefined);
  const again=await f.authority.grantTrusted('prin.a',f.base);f.ledger.revokeRemoteEpoch(f.context.principalId);assert.throws(()=>f.authority.admit(f.context,'project.a','plugin.my-dev-kit','op.mdk.search','read'));assert.equal(f.authority.authorize(f.context.principalId,'project.a','plugin.my-dev-kit','op.mdk.search'),false);f.ledger.revokeGrant(again);
  f.advance(600001);assert.equal(f.authority.authorize(f.context.principalId,'project.a','plugin.my-dev-kit','op.mdk.search'),false);assert.ok(f.ledger.verifyCodingChain().ok);
 }finally{f.ledger.close();}
});
test('RSP-002/003 one-time proof, idempotency and restart preserve pending ACTION; audit failure grants nothing',{timeout:60000},async()=>{
 const f=await setup();try{
  await f.qualify();const action={...f.base,operationId:'op.mdk.index-refresh',effectClass:'write_project'};await f.authority.grantTrusted('prin.a',action);
  const coordinator=new DurableIntentCoordinator(f.ledger,f.now,f.authority),req={schemaVersion:1,requestId:'req.one',idempotencyKey:'idem.one',projectId:'project.a',pluginId:'plugin.my-dev-kit',operationId:action.operationId,params:{prompt:JSON.stringify({source:'src'})},requestedAt:new Date(f.now()).toISOString(),requiresUserApproval:true};
  const run=coordinator.prepareIntent(f.context.principalId,req);assert.equal(coordinator.prepareIntent(f.context.principalId,req).runId,run.runId);assert.throws(()=>coordinator.prepareIntent(f.context.principalId,{...req,params:{prompt:'changed'}}),/IDEMPOTENCY_CONFLICT/);
  assert.throws(()=>f.authority.issueApproval(f.context.principalId,run.runId,'read'));const proof=f.authority.issueApproval(f.context.principalId,run.runId,'action');assert.equal(coordinator.approveRun(f.other.principalId,run.runId,proof.approvalId,proof.approvalCode).kind,'NOT_FOUND');assert.equal(coordinator.approveRun(f.context.principalId,run.runId,proof.approvalId,'forged').kind,'DENIED');
  assert.equal(coordinator.approveRun(f.context.principalId,run.runId,proof.approvalId,proof.approvalCode).kind,'OK');assert.equal(coordinator.approveRun(f.context.principalId,run.runId,proof.approvalId,proof.approvalCode).duplicate,true);assert.equal(f.ledger.getRunEvidence(run.runId).launch,undefined);
  const pending=coordinator.prepareIntent(f.context.principalId,{...req,requestId:'req.pending',idempotencyKey:'idem.pending'});const pendingId=pending.runId;
  const active=coordinator.prepareIntent(f.context.principalId,{...req,requestId:'req.active',idempotencyKey:'idem.active'}),activeProof=f.authority.issueApproval(f.context.principalId,active.runId,'action');assert.equal(coordinator.approveRun(f.context.principalId,active.runId,activeProof.approvalId,activeProof.approvalCode).kind,'OK');
  f.authority.admit(f.context,'project.a','plugin.my-dev-kit',action.operationId,'action');const authorization=f.authority.authorizeLaunch(f.context.principalId,'project.a','plugin.my-dev-kit',action.operationId),registered=f.ledger.installedCliRegistrations()[0];
  assert.equal(f.ledger.commitLaunch(f.context.principalId,active.runId,new Date(f.now()).toISOString(),ctx=>({kind:'LAUNCH',states:validatedPath('QUEUED',[{state:'STARTING',reason:'LAUNCH_INTENT_COMMITTED'}]),launch:{authorizationGrantId:authorization.grantId,manifestFingerprint:registered.manifestFingerprint,executableSha256:registered.executableSha256,executionIdentity:'CALLER_TOKEN',executionProfile:'TRUSTED_INSTALLED_CLI_CALLER',consentBindingJson:authorization.consentBindingJson,securityTier:'PATH_CHECKS_ONLY',promptSha256:ctx.promptSnapshot.sha256,promptBytes:ctx.promptSnapshot.bytes,codeInputsSha256:registered.codeInputsDigest}})).kind,'LAUNCH_COMMITTED');
  const append=f.ledger.appendCodingEvent.bind(f.ledger);f.ledger.appendCodingEvent=()=>{throw new Error('injected audit failure');};await assert.rejects(f.authority.grantTrusted('prin.a',f.base));assert.equal(f.authority.authorize(f.context.principalId,'project.a','plugin.my-dev-kit','op.mdk.search'),false);f.ledger.appendCodingEvent=append;
  f.ledger.close();const recovered=new SqliteLedger(join(f.root,'authority.db'));try{const startup=new DurableIntentCoordinator(recovered,f.now);assert.equal(startup.recoverOnStartup(),1);assert.equal(startup.recoverOnStartup(),0);assert.equal(recovered.getRunDetailForPrincipal(f.context.principalId,active.runId).lifecycleState,'UNKNOWN');assert.equal(recovered.getRunEvidence(active.runId).launch.executionIdentity,'CALLER_TOKEN');assert.equal(recovered.getRunEvidence(active.runId).outcome,undefined,'requested identity is not observed identity after uncertain restart');assert.equal(recovered.getRunDetailForPrincipal(f.context.principalId,pendingId).lifecycleState,'AWAITING_USER_APPROVAL');assert.equal(recovered.getRunDetailForPrincipal(f.context.principalId,run.runId).lifecycleState,'QUEUED');assert.equal(recovered.getRunEvidence(run.runId).launch,undefined);assert.ok(recovered.verifyCodingChain().ok);}finally{recovered.close();}
 }finally{f.ledger.close();}
});
test('B5 pending ACTION consent expiry denies approval and survives restart without permission revival',{timeout:60000},async()=>{
 const f=await setup();let remote,reopened;
 try{
  await f.qualify();
  const consent={...f.base,operationId:'op.mdk.index-refresh',effectClass:'write_project'};
  const grant=await f.authority.grantTrusted('prin.a',consent);
  remote=new RemoteCliExecution({ledger:f.ledger,installed:f.installed,projectRoot:resolve('.'),dataRoot:f.root,telemetry:new ExecutionTelemetry(f.ledger),remoteIssuer:f.context.issuer,now:f.now});
  const input={schemaVersion:1,tool_id:'plugin.my-dev-kit',project_id:'project.a',operation_id:consent.operationId,arguments:{root:'.',source:'src',output:'.my-dev-kit'},request_id:'req.b5-expiring-action'};
  const pending=await remote.request('run_action',input,f.context);
  const detail=f.ledger.getRunDetailForPrincipal(f.context.principalId,pending.runId);
  assert.equal(pending.state,'AWAITING_USER_APPROVAL');
  assert.ok(remote.authority.authorizeLaunch(f.context.principalId,'project.a','plugin.my-dev-kit',consent.operationId));
  f.advance(600001);
  // The grant was never revoked: expiry alone must remove authority.
  assert.ok(f.ledger.getTrustedGrantScope(grant));
  assert.equal(remote.authority.authorizeLaunch(f.context.principalId,'project.a','plugin.my-dev-kit',consent.operationId),undefined);
  assert.equal(remote.authority.currentConsent(f.context.principalId,'project.a','plugin.my-dev-kit',consent.operationId),undefined);
  assert.throws(()=>remote.approveAction('prin.a',f.context.principalId,pending.runId,detail.fingerprint));
  await assert.rejects(remote.request('run_action',input,f.context));
  assert.equal(f.ledger.getRunDetailForPrincipal(f.context.principalId,pending.runId).lifecycleState,'AWAITING_USER_APPROVAL');
  assert.equal(f.ledger.getRunEvidence(pending.runId).launch,undefined);
  await remote.close();remote=undefined;f.ledger.close();
  reopened=new SqliteLedger(join(f.root,'authority.db'));
  const installed=new InstalledCliRegistrations(reopened),authority=new InstalledCliAuthority(reopened,installed,f.now);
  const coordinator=new DurableIntentCoordinator(reopened,f.now,authority);
  assert.equal(coordinator.recoverOnStartup(),0);
  assert.equal(authority.currentConsent(f.context.principalId,'project.a','plugin.my-dev-kit',consent.operationId),undefined);
  assert.throws(()=>authority.admit(f.context,'project.a','plugin.my-dev-kit',consent.operationId,'action'));
  assert.equal(authority.authorizeLaunch(f.context.principalId,'project.a','plugin.my-dev-kit',consent.operationId),undefined);
  assert.throws(()=>authority.issueApproval(f.context.principalId,pending.runId,'action'));
  assert.ok(reopened.getTrustedGrantScope(grant),'historical consent is retained');
  assert.equal(reopened.getRunDetailForPrincipal(f.context.principalId,pending.runId).lifecycleState,'AWAITING_USER_APPROVAL');
  assert.equal(reopened.getRunEvidence(pending.runId).launch,undefined);
  assert.ok(reopened.verifyCodingChain().ok);
 }finally{await remote?.close();reopened?.close();f.ledger.close();}
});

test('RSP-004 qualified dependency drift is stale without mutating installed package',{timeout:60000},async()=>{
 const f=await setup();try{await f.qualify();const r=f.ledger.installedCliRegistrations()[0];f.ledger.updateInstalledCliRegistration({...r,dependencyDigest:'0'.repeat(64)});assert.equal((await f.installed.inspect(r.toolId)).identity,'STALE');await assert.rejects(f.authority.grantTrusted('prin.a',f.base));assert.deepEqual(await f.installed.reviews(),[]);}finally{f.ledger.close();}
});
test('RSP-002/003 old run identity cannot be relabeled by new qualification or principal epoch',{timeout:90000},async()=>{
 const f=await setup();let remote;try{await f.qualify();remote=new RemoteCliExecution({ledger:f.ledger,installed:f.installed,projectRoot:resolve('.'),dataRoot:f.root,telemetry:new ExecutionTelemetry(f.ledger),remoteIssuer:f.context.issuer,now:f.now});
  const grant={...f.base,operationId:'op.mdk.index-refresh',effectClass:'write_project'};await f.authority.grantTrusted('prin.a',grant);
  const input={schemaVersion:1,tool_id:'plugin.my-dev-kit',project_id:'project.a',operation_id:grant.operationId,arguments:{root:'.',source:'src',output:'.my-dev-kit'},request_id:'req.bound'},run=await remote.request('run_action',input,f.context),detail=f.ledger.getRunDetailForPrincipal(f.context.principalId,run.runId);assert.equal(run.state,'AWAITING_USER_APPROVAL');
  const record=f.ledger.installedCliRegistrations()[0];f.ledger.updateInstalledCliRegistration({...record,qualificationEvidence:'b'.repeat(64)});await f.authority.grantTrusted('prin.a',grant);
  assert.equal(await remote.authorized('get_run',{schemaVersion:1,run_id:run.runId},f.context),false);assert.throws(()=>remote.approveAction('prin.a',f.context.principalId,run.runId,detail.fingerprint));await assert.rejects(remote.request('run_action',input,f.context),/IDEMPOTENCY_CONFLICT/);assert.equal(f.ledger.getRunEvidence(run.runId).launch,undefined);
  const next=await remote.request('run_action',{...input,request_id:'req.new-binding'},f.context);assert.notEqual(next.runId,run.runId);f.ledger.revokeRemoteEpoch(f.context.principalId);const fresh={...f.context,epoch:1};await f.authority.grantTrusted('prin.a',grant);assert.equal(await remote.authorized('get_run',{schemaVersion:1,run_id:next.runId},fresh),false);const nextDetail=f.ledger.getRunDetailForPrincipal(f.context.principalId,next.runId);assert.throws(()=>remote.approveAction('prin.a',f.context.principalId,next.runId,nextDetail.fingerprint));assert.equal(f.ledger.getRunEvidence(next.runId).launch,undefined);
 }finally{await remote?.close();f.ledger.close();}
});
test('RSP-003 registration qualification updates cannot rewrite immutable owner/project/executable authority',{timeout:60000},async()=>{
 const f=await setup();try{const r=f.ledger.installedCliRegistrations()[0];for(const changed of [{ownerPrincipalId:'prin.other'},{projectId:'project.other'},{executableSha256:'0'.repeat(64)},{executableFileId:'changed'},{codeInputsDigest:'0'.repeat(64)},{state:'REGISTERED'}])assert.throws(()=>f.ledger.updateInstalledCliRegistration({...r,...changed}));assert.deepEqual(f.ledger.installedCliRegistrations()[0],r);}finally{f.ledger.close();}
});
test('RSP-008 unconfigured OAuth execution claims do not silently extend read-only provider authority',async()=>{
 const config={issuer:'https://issuer.example.invalid',resource:'https://gateway.example.invalid/mcp',discoveryUrl:'https://issuer.example.invalid/discovery',introspectionClientId:'local',introspectionSecretFile:'keys/introspection.dpapi'};
 const transport=async(url)=>new Response(JSON.stringify(url===config.discoveryUrl?{issuer:config.issuer,introspection_endpoint:config.issuer+'/introspect',authorization_endpoint:config.issuer+'/authorize',token_endpoint:config.issuer+'/token',code_challenge_methods_supported:['S256'],response_types_supported:['code'],introspection_endpoint_auth_methods_supported:['client_secret_basic']}:{active:true,iss:config.issuer,sub:'account',aud:config.resource,exp:Math.floor(Date.now()/1000)+300,token_type:'Bearer',scope:'centcom:catalog centcom:run_action'}),{headers:{'content-type':'application/json'}});
 const {verifier,metadata}=await createOAuthTokenVerifier(config,'local-test-secret',transport),requirements={issuer:config.issuer,audience:config.resource,now:Date.now(),requiredScopes:[],signal:new AbortController().signal};assert.deepEqual(metadata.scopes_supported,['centcom:catalog','centcom:read_documentation']);assert.deepEqual((await verifier.verify('fixture',requirements)).scopes,['centcom:catalog']);assert.equal(await verifier.verify('fixture',{...requirements,requiredScopes:['centcom:run_action']}),undefined);
});
