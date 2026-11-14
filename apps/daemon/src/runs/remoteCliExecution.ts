import {createHash} from 'node:crypto';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {GatewayInputs,PrepareIntentRequestV1Schema,PluginManifestV1Schema,type GatewayOperation,type TrustedInstalledCliScope} from '@my-centcom/contracts';
import type {RemotePrincipalContext} from '../projects/remoteTokenVerifier.js';
import {InstalledCliAuthority,INSTALLED_CLI_WARNING,INSTALLED_CLI_WARNING_VERSION} from '../projects/installedCliAuthority.js';
import type {InstalledCliRegistrations} from '../plugins/registry/installedCliRegistration.js';
import {inspectInstalledDependencies,validateFiniteArguments} from '../plugins/registry/installedCliQualification.js';
import {observeInstalledIndex,observeProjectSource,observeGeneratedIndex,assertInstalledIndexSource} from '../context/projectViewService.js';
import {validateRelativePath} from '../context/projectReadService.js';
import type {ExecutionTelemetry} from '../storage/executionTelemetry.js';
import type {SqliteLedger} from '../storage/sqliteLedger.js';
import {decideFiniteCliSnapshot} from '../artifacts/returnSnapshots.js';
import {DurableIntentCoordinator} from './durableIntentCoordinator.js';
import type {RunExecutor,LaunchAuthorizationPort} from './runExecutor.js';
import type {PluginManifestV1} from '@my-centcom/contracts';
import type {VerifiedCapabilityRegistry} from '../plugins/registry/verifiedCapabilityRegistry.js';

const sha=(v:string|Buffer)=>createHash('sha256').update(v).digest('hex');
const deny=():never=>{throw new Error('REMOTE_CLI_REFUSED');};
const terminal=new Set(['COMPLETED','FAILED','CANCELLED','UNKNOWN']);
export interface GatewayExecutionPort {
  authorized(name:GatewayOperation,input:unknown,p:RemotePrincipalContext):Promise<boolean>;
  request(name:GatewayOperation,input:unknown,p:RemotePrincipalContext):Promise<unknown>;
}

/** Structural C05 port. C06 owns constructing the driver and supervised runtime. */
export type InstalledCliExecutorFactory=(input:{
  principalId:string;projectRoot:string;manifest:PluginManifestV1;registry:VerifiedCapabilityRegistry;authority:LaunchAuthorizationPort;
  readArguments:(runId:string)=>unknown;verifyCode:()=>Promise<boolean>;
  authorize:(runId:string,operationId:string)=>boolean;
  revalidateCodeAtLaunch:(runId:string,operationId:string,args:Record<string,string|number|boolean|null>)=>boolean;
  beforeEffects:(runId:string,operationId:string,args:Record<string,string|number|boolean|null>)=>unknown;
  afterEffects:(runId:string,operationId:string,before:unknown,result:Readonly<{outcome:string;exitCode:number|null}>)=>Record<string,unknown>;
})=>Promise<RunExecutor>;

/** C05 transport facade. All reservation, approval, launch, locks and cancellation remain with the existing owners. */
export class RemoteCliExecution implements GatewayExecutionPort {
  readonly authority:InstalledCliAuthority;
  private coordinator:DurableIntentCoordinator;
  private executors=new Map<string,RunExecutor>();
  private pending=new Set<Promise<unknown>>();
  constructor(private o:{ledger:SqliteLedger;installed:InstalledCliRegistrations;projectRoot:string;dataRoot:string;telemetry:ExecutionTelemetry;executorFactory?:InstalledCliExecutorFactory;remoteIssuer?:string;now?:()=>number}){
    this.authority=new InstalledCliAuthority(o.ledger,o.installed,o.now);
    this.coordinator=new DurableIntentCoordinator(o.ledger,o.now,this.authority);
  }
  private now(){return (this.o.now??Date.now)();}
  localReview(principalId:string){
    if(!this.o.ledger.principalIsEnabled(principalId))return deny();
    const records=this.o.ledger.installedCliRegistrations().filter(r=>r.ownerPrincipalId===principalId);
    return {schemaVersion:1,warning:INSTALLED_CLI_WARNING,warningVersion:INSTALLED_CLI_WARNING_VERSION,
      principals:this.o.remoteIssuer?this.o.ledger.remotePrincipalsForIssuer(this.o.remoteIssuer).filter(p=>p.enabled):[],
      pending:records.flatMap(r=>this.o.ledger.pendingInstalledCliRuns(r.projectId,r.toolId).filter(run=>this.o.installed.registry.get(r.toolId)?.operations.find(o=>o.operationId===run.operationId)?.effectClass==='write_project').map(run=>({runId:run.runId,principalId:run.principalId,projectId:run.projectId,toolId:run.pluginId,operationId:run.operationId,fingerprint:run.fingerprint,arguments:JSON.parse(this.o.ledger.getRunExecutionInput(run.principalId,run.runId)!.promptText).arguments}))) };
  }
  async consent(localPrincipalId:string,input:{principalId:string;toolId:string;operationId:string;effectClass:'read'|'write_project';warningVersion:string}){
    const r=this.record(input.toolId),root=this.o.ledger.getProjectRoot(r.projectId);if(!root||!this.o.remoteIssuer||!this.o.ledger.remotePrincipalsForIssuer(this.o.remoteIssuer).some(p=>p.principalId===input.principalId&&p.enabled))return deny();
    return this.authority.grantTrusted(localPrincipalId,{...input,pluginId:r.toolId,projectId:r.projectId,expiresAt:new Date(this.now()+600000).toISOString(),outputDirectory:join(root,'.my-dev-kit')});
  }
  private record(tool:string){const r=this.o.ledger.installedCliRegistrations().find(r=>r.toolId===tool);if(!r)return deny();return r;}
  private run(p:RemotePrincipalContext,id:string){const r=this.o.ledger.getRunDetailForPrincipal(p.principalId,id);if(!r)return deny();return r;}
  private identity(scope:TrustedInstalledCliScope){const {expiresAt,...identity}=scope;return identity;}
  private boundArguments(principalId:string,runId:string,scope:TrustedInstalledCliScope):unknown {
    const input=this.o.ledger.getRunExecutionInput(principalId,runId);if(!input)return deny();
    const stored=JSON.parse(input.promptText);
    if(stored.schemaVersion!==1||JSON.stringify(stored.consentIdentity)!==JSON.stringify(this.identity(scope)))return deny();
    return stored.arguments;
  }
  async authorized(name:GatewayOperation,raw:unknown,p:RemotePrincipalContext){
    try{
      const input=GatewayInputs[name].parse(raw);
      if(name==='catalog'||name==='read_documentation')return false;
      const r='run_id' in input?this.run(p,input.run_id):undefined;
      const project=r?.projectId??('project_id' in input?input.project_id:deny()),tool=r?.pluginId??('tool_id' in input?input.tool_id:deny()),op=r?.operationId??('operation_id' in input?input.operation_id:deny());
      if(!project||!tool||!op)return false;
      const record=this.record(tool),manifest=PluginManifestV1Schema.parse(JSON.parse(record.manifestJson)),def=manifest.operations[op as keyof typeof manifest.operations];if(!def)return false;
      if(name==='run_read'&&def.effectClass!=='read'||name==='run_action'&&def.effectClass==='read')return false;
      const consent=this.authority.admit(p,project,tool,op,def.effectClass==='read'?'read':'action');
      if(r)this.boundArguments(p.principalId,r.runId,consent.scope);
      if((await this.o.installed.inspect(tool))?.identity!=='VERIFIED')return false;
      if('arguments' in input)validateFiniteArguments(def.inputSchema,input.arguments);
      return true;
    }catch{return false;}
  }
  /** Only an authenticated local Chrome principal can approve an exact ACTION fingerprint. No MCP flag or proof is accepted. */
  approveAction(localPrincipalId:string,remotePrincipalId:string,runId:string,fingerprint:string){
    const r=this.o.ledger.getRunDetailForPrincipal(remotePrincipalId,runId);
    if(!r||!this.o.ledger.principalIsEnabled(localPrincipalId)||this.record(r.pluginId).ownerPrincipalId!==localPrincipalId||r.fingerprint!==fingerprint)return deny();
    const consent=this.authority.currentConsent(remotePrincipalId,r.projectId,r.pluginId,r.operationId);if(!consent)return deny();this.boundArguments(remotePrincipalId,runId,consent.scope);
    const proof=this.authority.issueApproval(remotePrincipalId,runId,'action');
    return this.coordinator.approveRun(remotePrincipalId,runId,proof.approvalId,proof.approvalCode,'LOCAL_RISK_CONFIRMATION');
  }
  private indexSubject(project:string,tool:string){return 'index.'+sha(JSON.stringify([project,tool,'.my-dev-kit']));}
  private currentIndex(project:string,tool:string,root:string){
    const observed=observeInstalledIndex(root),events=this.o.ledger.readCodingEvents({subjectId:this.indexSubject(project,tool)}),last=[...events].reverse().find(e=>e.event==='INSTALLED_CLI_INDEX_OBSERVED'&&e.decision==='ALLOWED');
    if(!last||!this.o.ledger.verifyCodingChain().ok||JSON.parse(last.detailJson).indexSha256!==observed.digest)return deny();return observed;
  }
  private async executor(principal:string,project:string,tool:string){
    const k=JSON.stringify([principal,project,tool]),existing=this.executors.get(k);if(existing)return existing;
    const record=this.record(tool),root=this.o.ledger.getProjectRoot(project);if(!root)return deny();
    const manifest=PluginManifestV1Schema.parse(JSON.parse(record.manifestJson));if(!this.o.executorFactory)return deny();
    const verify=()=>{try{const r=this.record(tool);return r.qualification==='QUALIFIED'&&r.enabled&&r.dependencyDigest===inspectInstalledDependencies(r.packageRoot).digest;}catch{return false;}};
    const executor=await this.o.executorFactory({registry:this.o.installed.registry,manifest,projectRoot:root,principalId:principal,authority:this.authority,
      readArguments:id=>{const run=this.o.ledger.getRunDetailForPrincipal(principal,id);if(!run)return deny();const consent=this.authority.currentConsent(principal,project,tool,run.operationId);if(!consent)return deny();return this.boundArguments(principal,id,consent.scope);},
      verifyCode:async()=>verify(),revalidateCodeAtLaunch:(_id,op,args)=>{if(!verify())return false;if(manifest.operations[op as keyof typeof manifest.operations].effectClass!=='read')assertInstalledIndexSource(root,String(args.source));else this.currentIndex(project,tool,root);return true;},
      authorize:(id,op)=>{try{const run=this.o.ledger.getRunDetailForPrincipal(principal,id),consent=this.authority.authorizeLaunch(principal,project,tool,op);if(!run||!consent||run.projectId!==project||run.pluginId!==tool||run.operationId!==op||!['QUEUED','STARTING'].includes(run.lifecycleState))return false;this.boundArguments(principal,id,consent.scope);return true;}catch{return false;}},
      beforeEffects:(_id,op,args)=>{
        const source=observeProjectSource(root),action=manifest.operations[op as keyof typeof manifest.operations].effectClass!=='read';
        if(!action)this.currentIndex(project,tool,root);
        else {
          if(existsSync(join(root,'.my-dev-kit')))observeGeneratedIndex(root);
          assertInstalledIndexSource(root,String(args.source));
        }
        return {source:source.digest,index:action?undefined:this.currentIndex(project,tool,root).digest};
      },
      afterEffects:(id,op,b,result)=>{
        const before=b as {source:string;index?:string},source=observeProjectSource(root);if(source.digest!==before.source)return deny();
        const action=manifest.operations[op as keyof typeof manifest.operations].effectClass!=='read';
        if(action&&result.outcome==='EXITED'&&result.exitCode===0&&op==='op.mdk.index-refresh'){
          const index=observeInstalledIndex(root);this.o.ledger.appendCodingEvent({at:new Date(this.now()).toISOString(),runId:id,subjectKind:'GRANT',subjectId:this.indexSubject(project,tool),event:'INSTALLED_CLI_INDEX_OBSERVED',decision:'ALLOWED',detail:{indexSha256:index.digest,sourceSha256:source.digest,profile:'TRUSTED_INSTALLED_CLI_CALLER'}});
          return {sourceSha256:source.digest,indexSha256:index.digest,sourceUnchanged:true,isolation:'NOT_ISOLATED'};
        }
        if(!action&&this.currentIndex(project,tool,root).digest!==before.index)return deny();
        return {sourceSha256:source.digest,sourceUnchanged:true,isolation:'NOT_ISOLATED'};
      }});
    this.executors.set(k,executor);return executor;
  }
  async request(name:GatewayOperation,raw:unknown,p:RemotePrincipalContext):Promise<unknown>{
    if(!await this.authorized(name,raw,p))return deny();
    const input=GatewayInputs[name].parse(raw);
    if(name==='run_read'||name==='run_action'){
      const v=GatewayInputs[name].parse(input),record=this.record(v.tool_id),manifest=PluginManifestV1Schema.parse(JSON.parse(record.manifestJson));
      const args=validateFiniteArguments(manifest.operations[v.operation_id].inputSchema,v.arguments);
      const consent=this.authority.currentConsent(p.principalId,v.project_id,v.tool_id,v.operation_id);if(!consent)return deny();
      const reserved=this.coordinator.prepareIntent(p.principalId,PrepareIntentRequestV1Schema.parse({schemaVersion:1,requestId:v.request_id,projectId:v.project_id,pluginId:v.tool_id,operationId:v.operation_id,idempotencyKey:'remote.'+sha(v.request_id),requestedAt:new Date(this.now()).toISOString(),requiresUserApproval:true,params:{prompt:JSON.stringify({schemaVersion:1,arguments:args,executionProfile:'TRUSTED_INSTALLED_CLI_CALLER',qualification:record.qualificationEvidence,manifest:record.manifestFingerprint,consentIdentity:this.identity(consent.scope)})}}));
      let run=this.run(p,reserved.runId);
      if(name==='run_read'&&run.lifecycleState==='AWAITING_USER_APPROVAL'){
        const proof=this.authority.issueApproval(p.principalId,run.runId,'read');const approved=this.coordinator.approveRun(p.principalId,run.runId,proof.approvalId,proof.approvalCode);if(approved.kind!=='OK')return deny();run=this.run(p,run.runId);
      }
      if(run.lifecycleState==='QUEUED'){
        const executor=await this.executor(p.principalId,run.projectId,run.pluginId);
        // Gateway pre-effect audit has already committed. Retry never dispatches a launched/uncertain run.
        const task=executor.execute(p.principalId,run.runId);this.pending.add(task);void task.catch(()=>undefined).finally(()=>this.pending.delete(task));
      }
      return {runId:run.runId,state:this.run(p,run.runId).lifecycleState,acceptedAt:reserved.createdAt,replayed:reserved.duplicate};
    }
    if(!('run_id' in input))return deny();const run=this.run(p,input.run_id),e=this.o.ledger.getRunEvidence(run.runId);
    if(name==='cancel_run'){
      if(terminal.has(run.lifecycleState))return {runId:run.runId,state:run.lifecycleState,cancelDisposition:'ALREADY_TERMINAL'};
      const executor=this.executors.get(JSON.stringify([p.principalId,run.projectId,run.pluginId]));
      if(['STARTING','RUNNING','CANCEL_REQUESTED'].includes(run.lifecycleState)){if(!executor)return deny();await executor.cancel(p.principalId,run.runId);return {runId:run.runId,state:this.run(p,run.runId).lifecycleState,cancelDisposition:'REQUESTED'};}
      const c=this.coordinator.cancelRun(p.principalId,run.runId);if(c.kind!=='OK')return deny();return {runId:run.runId,state:c.lifecycleState,cancelDisposition:'NOT_EXECUTING'};
    }
    if(name==='get_run'){
      const offset=this.offset('cursor' in input&&typeof input.cursor==='string'?input.cursor:undefined,run.runId,run.fingerprint),events=e.lifecycle.filter(v=>v.sequenceNo>offset).slice(0,100),more=e.lifecycle.some(v=>v.sequenceNo>(events.at(-1)?.sequenceNo??offset));
      return {runId:run.runId,projectId:run.projectId,toolId:run.pluginId,operationId:run.operationId,state:run.lifecycleState,lastConfirmedStage:e.lifecycle.at(-1)?.state??'CREATED',events:events.map(v=>({sequence:v.sequenceNo,state:v.state,occurredAt:v.occurredAt})),...(more?{nextCursor:this.cursor(run.runId,run.fingerprint,events.at(-1)!.sequenceNo)}:{})};
    }
    if(name==='read_result'){
      const v=GatewayInputs.read_result.parse(input);if(v.artifact_id)return deny();
      const root=this.o.ledger.getProjectRoot(run.projectId);if(!root)return deny();const index=this.currentIndex(run.projectId,run.pluginId,root);
      const snapshot=this.o.ledger.prepareReturnSnapshot(p.principalId,run.runId,new Date(this.now()).toISOString(),(r,ev)=>decideFiniteCliSnapshot(r.runId,r.lifecycleState,ev));if(snapshot.kind!=='OK')return deny();
      const parsed=JSON.parse(snapshot.snapshot.text),clean=this.sanitize(parsed),text=JSON.stringify(clean),digest=sha(text),offset=this.offset(v.cursor,run.runId,digest);if(offset>text.length)return deny();
      let end=Math.min(text.length,offset+4096);if(end<text.length&&/[\uD800-\uDBFF]/.test(text[end-1]))end--;
      const record=this.record(run.pluginId),path=typeof parsed.filePath==='string'?parsed.filePath:undefined,file=path?index.files.find(f=>f.rel===path):undefined;
      if(path&&(!file||!validateRelativePath(path,{allowRoot:false}).ok))return deny();
      if(file&&typeof parsed.content==='string'){
        const lines=readFileSync(join(root,file.rel),'utf8').split(/\r?\n/),start=parsed.startLine,endLine=parsed.endLine;
        if(!Number.isInteger(start)||!Number.isInteger(endLine)||start<1||endLine<start||endLine>lines.length||lines.slice(start-1,endLine).join('\n')!==parsed.content)return deny();
      }
      return {resultId:snapshot.snapshot.returnId,text:text.slice(offset,end),sha256:digest,provenance:[{projectId:run.projectId,...(file?{relativePath:file.rel,...(Number.isInteger(parsed.startLine)?{startLine:parsed.startLine,endLine:parsed.endLine}:{} )}:{}),contentSha256:file?.sha256??digest,...(typeof parsed.content==='string'?{rangeSha256:sha(parsed.content)}:{}),cliVersion:record.installedVersion,docsDigest:sha(JSON.stringify(record.documentation.map(d=>d.sha256))),indexSnapshotId:'index.'+index.digest,freshness:'CURRENT'}],omissions:['ABSOLUTE_PATHS_OMITTED','UNTRUSTED_CLI_OUTPUT','TASK_CORRECTNESS_NOT_VERIFIED'],freshness:'CURRENT',...(end<text.length?{nextCursor:this.cursor(run.runId,digest,end)}:{})};
    }
    return deny();
  }
  private sanitize(v:unknown,depth=0):unknown{
    if(depth>32)return deny();if(typeof v==='string'){if(v.length>65536||/(?:[A-Za-z]:[\\/]|\\\\)/.test(v))return '[ABSOLUTE_PATH_OMITTED]';return v;}
    if(Array.isArray(v))return v.map(x=>this.sanitize(x,depth+1));if(v&&typeof v==='object'){const out:Record<string,unknown>={};for(const [k,x] of Object.entries(v)){if(['__proto__','prototype','constructor','absolutePath','indexDir','projectRoot'].includes(k))continue;out[k]=this.sanitize(x,depth+1);}return out;}return v;
  }
  private cursor(run:string,digest:string,offset:number){return Buffer.from(JSON.stringify([run,digest,offset])).toString('base64url');}
  private offset(cursor:string|undefined,run:string,digest:string){if(!cursor)return 0;try{const a=JSON.parse(Buffer.from(cursor,'base64url').toString());if(!Array.isArray(a)||a.length!==3||a[0]!==run||a[1]!==digest||!Number.isSafeInteger(a[2])||a[2]<0)return deny();return a[2] as number;}catch{return deny();}}
  async close(){await Promise.allSettled([...this.pending]);}
}
