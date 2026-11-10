import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';import{execFileSync}from'node:child_process';import{pathToFileURL}from'node:url';
import{SqliteLedger,sha256Hex}from'../../apps/daemon/dist/storage/sqliteLedger.js';
import{CodingAuthority}from'../../apps/daemon/dist/projects/codingAuthority.js';
import{CodingWorkflowService}from'../../apps/daemon/dist/runs/codingWorkflowService.js';
import{createGitEvidence}from'../../apps/daemon/dist/context/gitEvidence.js';
import{validateProposal}from'../../apps/daemon/dist/context/changeProposal.js';
import{findGit}from'../../apps/daemon/dist/runtime/provisionedExecution.js';
import{startSecureDaemon}from'../../apps/daemon/dist/bootstrap/secureMain.js';
import{lazySealer}from'../../apps/daemon/dist/storage/protectedSecrets.js';
export const origin='chrome-extension://'+'a'.repeat(32),buggy='export const shipping = n => n > 4500 ? 0 : 625;\n',fixed='export const shipping = n => n >= 4500 ? 0 : 625;\n';
export function scene({dir,ledger,principalId='prin.sw093',origin:targetOrigin=origin,now=Date.now}={}) {
 dir??=path.resolve('.switchyard-dev/cache/sw093',crypto.randomBytes(6).toString('hex'));fs.mkdirSync(dir,{recursive:true});const dbFile=path.join(dir,'ledger.db');ledger??=new SqliteLedger(dbFile);
 const at=new Date(now()).toISOString(),suffix=crypto.randomBytes(8).toString('hex'),projectId='project.'+suffix,runId='run.'+crypto.randomBytes(16).toString('hex'),proposalId='prop.'+crypto.randomBytes(18).toString('base64url');
 const repo=path.join(dir,'repository-'+suffix);fs.mkdirSync(repo);fs.writeFileSync(path.join(repo,'shipping.mjs'),buggy);fs.writeFileSync(path.join(repo,'README.md'),'Orders at or above4500 cents ship free.');
 const g=(...args)=>execFileSync(findGit(),['-C',repo,'-c','core.autocrlf=false','-c','core.hooksPath=NUL',...args],{windowsHide:true,encoding:'utf8',env:{SystemRoot:process.env.SystemRoot,GIT_CONFIG_GLOBAL:'NUL',GIT_CONFIG_NOSYSTEM:'1'}}).trim();
 g('init','-q');g('add','--','shipping.mjs','README.md');g('-c','user.name=fixture','-c','user.email=fixture@localhost.invalid','-c','commit.gpgsign=false','commit','-qm','disposable defect');const head=g('rev-parse','HEAD'),root=fs.realpathSync.native(repo);
 if(!ledger.principalExists(principalId)){ledger.insertChallenge('chal.'+suffix,targetOrigin,sha256Hex(suffix),new Date(now()+60000).toISOString());ledger.redeemPairing({challengeId:'chal.'+suffix,origin:targetOrigin,codeSha256:sha256Hex(suffix),nowMs:now(),principalId,tokenSha256:sha256Hex(suffix+'token'),tokenExpiresAtIso:new Date(now()+3600000).toISOString()});}
 ledger.insertProject(projectId,root,at);ledger.reserveIntent({runId,principalId,projectId,pluginId:'plugin.scripted',operationId:'op.proposal',requestId:'req.'+suffix,idempotencyKey:'idem.'+suffix,fingerprint:sha256Hex(suffix),promptText:'Inspect shipping policy and propose a correction',states:[{state:'CREATED',reason:'FIXTURE'},{state:'COMPLETED',reason:'FIXTURE'}],nowIso:at});
 const v=validateProposal({summary:'Inclusive free shipping threshold',operations:[{op:'modify',path:'shipping.mjs',preimageSha256:sha256Hex(buggy),content:fixed}]},{root});if(!v.ok)throw Error(v.code);
 ledger.insertCodingProposal({proposalId,runId,principalId,projectId,digest:v.digest,canonicalJson:v.canonicalJson,effectJson:JSON.stringify(v.effect),baseHead:head,createdAtIso:at});
 const authority=new CodingAuthority({ledger,now}),git=createGitEvidence({gitExecutablePath:findGit()});let executions=0;
 const deps={ledger,authority,git,tests:{run:async()=>{executions++;throw Error('CODE_EXECUTION_FORBIDDEN');},close:async()=>{}},workspacesRoot:path.join(dir,'workspaces'),journalsRoot:path.join(dir,'journals'),testTempRoot:path.join(dir,'temp'),now};
 const service=new CodingWorkflowService(deps);const grant=authority.grant({principalId,projectId,runId,operation:'PROPOSE',lifetimeMs:60000});if(!grant.ok)throw Error(grant.code);
 const sealed=service.finalizeProposal({principalId,proposalId,shownDigest:v.digest});if(!sealed.ok)throw Error(sealed.code);authority.revoke(grant.grantId);
 // Explicit fixture provenance; no CLI/model run is represented by this seed.
 ledger.appendCodingEvent({at,runId,subjectKind:'PROPOSAL',subjectId:proposalId,event:'SCRIPTED_PROPOSAL_FIXTURE',decision:'ALLOWED',detail:{inference:false}});
 const request=()=>({principalId,origin:targetOrigin,proposalId,projectId,digest:v.digest,baseHead:head,challenge:service.reviewedPatchView(principalId,targetOrigin,proposalId).challenge,action:'apply'});
 return{dir,dbFile,ledger,authority,service,deps,git,g,root,head,proposalId,runId,projectId,principalId,digest:v.digest,sealed:sealed.result,request,executions:()=>executions};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
 const cfg=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));const daemon=await startSecureDaemon({projectRoot:cfg.root,dataRoot:cfg.dataRoot,port:cfg.port??0});const ledger=new SqliteLedger(path.join(cfg.dataRoot,'secure-ledger.db'));let inst;
 process.on('message',async m=>{try{
  if(m.type==='session'){const file=path.join(cfg.dataRoot,'fixture-installation.json');inst=fs.existsSync(file)?JSON.parse(fs.readFileSync(file)):daemon.authority.createInstallation(m.origin);if(!fs.existsSync(file))fs.writeFileSync(file,JSON.stringify(inst),{flag:'wx'});process.send({type:'session',...daemon.authority.issueInstallationSession(inst.installationId,inst.secret,m.origin),port:daemon.port,installationId:inst.installationId});}
  else if(m.type==='seed'){const s=scene({dir:cfg.dir,ledger,principalId:inst.principalId,origin:inst.extensionOrigin});const text='Inspect shipping and propose a correction',captureId='cap.'+crypto.randomBytes(16).toString('hex'),at=new Date().toISOString();
   ledger.storeCapture({captureId,principalId:inst.principalId,sha256:sha256Hex(text),bytes:Buffer.byteLength(text),sealed:lazySealer(cfg.dataRoot)().seal({text,binding:{tabId:1,windowId:1,frameId:0,documentId:'DOC093',nonce:'nonce-sw093',sourceUrl:'https://chatgpt.com/c/sw093'},fidelity:'PASTED_PLAIN_TEXT',lineEndingsNormalized:0}),createdAt:at,expiresAt:new Date(Date.now()+1800000).toISOString()});ledger.bindCaptureRun(inst.principalId,captureId,s.runId,'RUN_CLICK');
   process.send({type:'seed',runId:s.runId,proposalId:s.proposalId,projectId:s.projectId,root:s.root,head:s.head,digest:s.digest});}
  else if(m.type==='close'){ledger.close();await daemon.close();process.exit(0);}
  else if(m.type==='arm-crash'){
   // Test-only fault at the existing applier seam, reached through the real HTTP/worker/panel path.
   const apply=CodingWorkflowService.prototype.reviewedApply;
   CodingWorkflowService.prototype.reviewedApply=function(i){return apply.call(this,{...i,faults:{before:at=>{if(at==='AFTER_OP')process.exit(93);}}});};process.send({type:'armed'});
  }
  else if(m.type==='arm-commit-crash'){
   const commit=CodingWorkflowService.prototype.reviewedCommit;
   CodingWorkflowService.prototype.reviewedCommit=function(i){const deps=this.d,git=deps.git;deps.git={...git,finishCommit:(...args)=>{git.finishCommit(...args);process.exit(94);}};return commit.call(this,i);};process.send({type:'commit-armed'});
  }
 }catch(e){process.send({type:'error',message:String(e)});}});process.send({type:'ready',port:daemon.port});
}
