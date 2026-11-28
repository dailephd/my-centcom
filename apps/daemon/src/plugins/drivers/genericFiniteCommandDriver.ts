import {createHash} from 'node:crypto';
import {basename} from 'node:path';
import {AuthorizedInvocationSchema,NormalizedEventV1Schema,PluginManifestV1Schema,RunReceiptSchema,CancelReceiptSchema,CapabilityReportSchema,NormalizedResultSchema,type PluginDriver,type AuthorizedInvocation,type PluginManifestV1} from '@my-centcom/contracts';
import {createBoundedProcessHost,type ProcessObserver,type ProcessHostResult} from '../../runtime/boundedProcessHost.js';
import type {WindowsJobSupervisor} from '../../runtime/windows/windowsJobSupervisor.js';
import type {ExecutionDriverPort,DriverOutcomePort} from '../../runs/runExecutor.js';
import {fingerprintManifest,type VerifiedCapabilityRegistry} from '../registry/verifiedCapabilityRegistry.js';
import {validateFiniteArguments} from '../registry/installedCliQualification.js';

const sha=(s:string)=>createHash('sha256').update(s).digest('hex');
/** A finite data adapter over the existing host. It never selects a shell, downloads code or decodes Codex frames. */
export function createGenericFiniteCommandDriver(o:{
  registry:VerifiedCapabilityRegistry;manifest:PluginManifestV1;projectRoot:string;childTempDirectory:string;supervisor:WindowsJobSupervisor;
  readArguments:(runId:string)=>unknown;verifyCode:()=>Promise<boolean>;authorize:(runId:string,operationId:string)=>boolean;
  revalidateCodeAtLaunch:(runId:string,operationId:string,args:Record<string,string|number|boolean|null>)=>boolean;
  assertEvidenceWritable:()=>void;
  environment?:Readonly<Record<string,string>>;
  /** Trusted narrowing of reviewed argv, e.g. a qualified language selector. Never received over MCP. */
  argvSuffix?:Readonly<Record<string,readonly string[]>>;
  beforeEffects?: (runId:string,operationId:string,args:Record<string,string|number|boolean|null>)=>unknown;
  afterEffects?: (runId:string,operationId:string,before:unknown,result:ProcessHostResult)=>Record<string,unknown>;
}):ExecutionDriverPort & PluginDriver {
  if(o.supervisor.executionIdentity!=='CALLER_TOKEN')throw new Error('GENERIC_PROFILE_IDENTITY_MISMATCH');
  const manifest=PluginManifestV1Schema.parse(structuredClone(o.manifest)),suffix=structuredClone(o.argvSuffix??{});
  if(manifest.kind!=='command'||manifest.state!=='registered')throw new Error('GENERIC_COMMAND_MANIFEST_REQUIRED');
  const observers=new Map<string,ProcessObserver>(),hosts=new Map<string,ReturnType<typeof createBoundedProcessHost>>(),outcomes=new Map<string,Promise<DriverOutcomePort>>();
  const prepared=new Map<string,{operationId:string;fingerprint:string;exeSha:string;args:string[];effectClass:string;inputDigest:string;maxOutputBytes:number;timeoutMs:number;codeDigest:string|null}>();
  async function prepare(runId:string,operationId:string){
    try {
    if(prepared.size>=128&&!prepared.has(runId))return {ok:false as const,code:'GENERIC_PREPARATION_BOUND'};
    if(outcomes.has(runId))return {ok:false as const,code:'DUPLICATE_RUN'};
    const inspected=await o.registry.inspectOperation(manifest.id,operationId),def=manifest.operations[operationId as keyof typeof manifest.operations];
    if(!inspected.ok||!def||inspected.record.manifestFingerprint!==fingerprintManifest(manifest)||!(await o.verifyCode())||!o.authorize(runId,operationId))return {ok:false as const,code:'GENERIC_ADMISSION_REFUSED'};
    if(def.timeoutMs>120000||def.outputBounds.maxOutputBytes>65536)return {ok:false as const,code:'GENERIC_LIMITS_UNQUALIFIED'};
    const values=validateFiniteArguments(def.inputSchema,o.readArguments(runId));
    const argv=def.executablePolicy.args.map(arg=>{
      const m=/^\{\{([A-Za-z][A-Za-z0-9_-]*)\}\}$/.exec(arg);
      if(m){if(!Object.hasOwn(values,m[1]))throw new Error('CLI_ARGUMENTS_INVALID');const value=String(values[m[1]]);if(value.startsWith('-')||/[;&|`$<>]/.test(value))throw new Error('CLI_ARGUMENTS_INVALID');return value;}
      if(arg.includes('{{')||arg.includes('}}'))throw new Error('CLI_TEMPLATE_INVALID');return arg;
    });
    argv.push(...(suffix[operationId]??[]));
    if(/^(node|python|python3|powershell|pwsh|cmd)(\.exe)?$/i.test(basename(inspected.record.executable.canonicalPath))&&(!inspected.record.codeInputs.some(f=>f.canonicalPath===argv[0])||argv.some(a=>['-e','--eval','-c','/c','-EncodedCommand'].includes(a))))throw new Error('GENERIC_CODE_INPUT_REQUIRED');
    if(argv.some(a=>/[\u0000-\u001f\u007f]/.test(a))||def.executablePolicy.allowShell!==false||!def.executablePolicy.windowsHide)throw new Error('CLI_TEMPLATE_INVALID');
    const plan={operationId,fingerprint:inspected.record.manifestFingerprint,exeSha:inspected.record.executable.sha256,args:argv,effectClass:def.effectClass,inputDigest:sha(JSON.stringify(values)),maxOutputBytes:Math.min(def.outputBounds.maxOutputBytes,65536),timeoutMs:Math.min(def.timeoutMs,120000),codeDigest:inspected.record.codeInputsSha256};
    prepared.set(runId,plan);
    return {ok:true as const,plan:{manifestFingerprint:plan.fingerprint,executableSha256:plan.exeSha,timeoutMs:plan.timeoutMs,executionIdentity:'CALLER_TOKEN',executionProfile:'TRUSTED_INSTALLED_CLI_CALLER' as const,inputTransport:'NONE' as const,codeInputsSha256:plan.codeDigest,effectClass:plan.effectClass,maxOutputBytes:plan.maxOutputBytes,argvTemplate:def.executablePolicy.args,pinnedFiles:{qualifiedArgvPolicy:sha(JSON.stringify(suffix))}}};
    }catch{return {ok:false as const,code:'GENERIC_PREPARE_REFUSED'};}
  }
  async function invoke(raw:AuthorizedInvocation){
    const inv=AuthorizedInvocationSchema.parse(raw),plan=prepared.get(inv.runId);
    if(!plan||!observers.has(inv.runId)||inv.pluginId!==manifest.id||inv.operationId!==plan.operationId||inv.workingDirectory!==o.projectRoot||inv.timeoutMs!==plan.timeoutMs||outcomes.has(inv.runId))throw new Error('GENERIC_INVOCATION_REFUSED');
    const input=validateFiniteArguments(manifest.operations[inv.operationId].inputSchema,o.readArguments(inv.runId));
    const current=await o.registry.inspectOperation(manifest.id,inv.operationId);
    if(!current.ok||current.record.manifestFingerprint!==plan.fingerprint||current.record.executable.sha256!==plan.exeSha||sha(JSON.stringify(input))!==plan.inputDigest||!(await o.verifyCode())||!o.authorize(inv.runId,inv.operationId))throw new Error('GENERIC_IDENTITY_OR_GRANT_CHANGED');
    const before=o.beforeEffects?.(inv.runId,inv.operationId,input);
    o.assertEvidenceWritable();
    const sink=observers.get(inv.runId)!;
    const evidence:ProcessObserver={lifecycle:(stage,data)=>sink.lifecycle(stage,data),chunk:(stream,bytes)=>{
      // Source-bearing stdout is protected result data, not a diagnostic log. Preserve incremental line order without its contents.
      if(stream==='stdout'){const lines=Buffer.from(bytes).toString('utf8').split('\n');sink.chunk(stream,Buffer.from(lines.map((line,i)=>line.length||i<lines.length-1?'[CLI_OUTPUT_REDACTED]':'').join('\n')));}
      else sink.chunk(stream,bytes);
    }};
    const host=createBoundedProcessHost({approvedProjectRoot:o.projectRoot,approvedExecutablePath:current.record.executable.canonicalPath,approvedExecutableSha256:plan.exeSha,supervisor:o.supervisor,observer:evidence,reviewedEnvironment:o.environment,beforeLaunch:()=>{o.assertEvidenceWritable();return o.revalidateCodeAtLaunch(inv.runId,inv.operationId,input)&&o.authorize(inv.runId,inv.operationId);},limits:{timeoutMs:plan.timeoutMs,maxStdoutBytes:plan.maxOutputBytes,maxStderrBytes:16384}});
    hosts.set(inv.runId,host);
    let observed:ProcessHostResult|undefined;
    const environment={SystemRoot:process.env.SystemRoot??'C:\\Windows',TEMP:o.childTempDirectory,TMP:o.childTempDirectory};
    if(Object.keys(o.environment??{}).some(k=>/^(PATH|PATHEXT|COMSPEC|SYSTEMROOT|TEMP|TMP|NODE_OPTIONS|LD_.*|.*DLL.*)$/i.test(k)))throw new Error('GENERIC_ENVIRONMENT_REFUSED');
    const promise=host.run({runId:inv.runId,executablePath:current.record.executable.canonicalPath,args:plan.args,cwd:o.projectRoot,environment}).then((result):DriverOutcomePort=>{
      observed=result;
      let output=result.stdoutUtf8;const processOutcome=result.outcome;let metadata:Record<string,unknown>={},outputValidated=false,effectsUncertain=false;
      try{
        if(output.includes('\ufffd')||output.includes('\0')||Buffer.byteLength(output)>plan.maxOutputBytes||result.stdoutTruncated||output.split('\n').length>(manifest.operations[inv.operationId].outputBounds.maxLineCount??2000))throw new Error();
        if(result.outcome==='EXITED'&&result.exitCode===0){
          if(manifest.operations[inv.operationId].outputSchema?.type==='string'){
            if(/[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(output))throw new Error();
            const schema=manifest.operations[inv.operationId].outputSchema!;
            if(output.length>Number(schema.maxLength??16384)||(schema.pattern&&(typeof schema.pattern!=='string'||schema.pattern.length>1024||!new RegExp(schema.pattern).test(output))))throw new Error();
            output=JSON.stringify({text:output,format:'bounded-text-v1',untrustedOutput:true});
            if(Buffer.byteLength(output)>plan.maxOutputBytes)throw new Error();
          }else{const parsed:unknown=JSON.parse(output);if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw new Error();}
          outputValidated=true;
        }
      }catch{output='';outputValidated=false;}
      try{metadata=o.afterEffects?.(inv.runId,inv.operationId,before,result)??{};}
      catch{effectsUncertain=true;output='';outputValidated=false;}
      if(plan.effectClass!=='read'&&(result.outcome!=='EXITED'||result.exitCode!==0||!outputValidated))effectsUncertain=true;
      const events=[];for(let i=0;i<output.length;i+=4096)events.push(NormalizedEventV1Schema.parse({schemaVersion:1,eventId:`evt.${inv.runId}.${events.length+1}`,runId:inv.runId,projectId:inv.projectId,pluginId:inv.pluginId,timestamp:new Date().toISOString(),eventKind:'stdout_chunk',payload:{text:output.slice(i,i+4096),truncated:false}}));
      events.push(NormalizedEventV1Schema.parse({schemaVersion:1,eventId:`evt.${inv.runId}.${events.length+1}`,runId:inv.runId,projectId:inv.projectId,pluginId:inv.pluginId,timestamp:new Date().toISOString(),eventKind:outputValidated?'run_completed':'run_failed',payload:{metadata,untrustedOutput:true,taskValidation:'NOT_VERIFIED',effectsUncertain}}));
      const sev=result.supervision;
      return {kind:'FINISHED',processOutcome,processLaunched:sev?.processLaunched??false,exitCode:result.exitCode,treeTerminated:result.processTreeTerminated,childTokenVerified:sev?.childTokenVerified??false,observedExecutionIdentity:sev?.observedExecutionIdentity??null,callerTokenVerified:sev?.callerTokenVerified??false,outputValidated,effectsUncertain,supervisionProtocol:sev?.protocol??null,stdoutSha256:sha(result.stdoutUtf8),stdoutBytes:Buffer.byteLength(result.stdoutUtf8),stdoutTruncated:result.stdoutTruncated,stderrBytes:Buffer.byteLength(result.stderrUtf8),stderrTruncated:result.stderrTruncated,stdinStatus:'NOT_REQUESTED',stdinBytesWritten:null,durationMs:result.durationMs,finalMessage:null,events};
    }).catch(():DriverOutcomePort=>{if(!observed)return {kind:'NOT_LAUNCHED',code:'GENERIC_HOST_REFUSED'};const r=observed;return {kind:'FINISHED',processOutcome:r.outcome,processLaunched:r.supervision?.processLaunched??false,exitCode:r.exitCode,treeTerminated:r.processTreeTerminated,childTokenVerified:r.supervision?.childTokenVerified??false,observedExecutionIdentity:r.supervision?.observedExecutionIdentity??null,callerTokenVerified:r.supervision?.callerTokenVerified??false,outputValidated:false,effectsUncertain:true,supervisionProtocol:r.supervision?.protocol??null,stdoutSha256:sha(r.stdoutUtf8),stdoutBytes:Buffer.byteLength(r.stdoutUtf8),stdoutTruncated:r.stdoutTruncated,stderrBytes:Buffer.byteLength(r.stderrUtf8),stderrTruncated:r.stderrTruncated,stdinStatus:'NOT_REQUESTED',stdinBytesWritten:null,durationMs:r.durationMs,finalMessage:null,events:[]};}).finally(()=>{void host.close();hosts.delete(inv.runId);observers.delete(inv.runId);});
    outcomes.set(inv.runId,promise);
    return RunReceiptSchema.parse({runId:inv.runId,pluginId:inv.pluginId,operationId:inv.operationId,startedAt:new Date().toISOString()});
  }
  return {pluginId:manifest.id,executionIdentity:'CALLER_TOKEN',outputProfile:'generic-json-v1',prepare,invoke,
    probe:async()=>CapabilityReportSchema.parse({pluginId:manifest.id,installed:await o.verifyCode(),installedVersion:manifest.version,capabilities:{supportsSession:false,supportsApproval:false,supportsResume:false,supportsStreaming:false},details:{profile:'TRUSTED_INSTALLED_CLI_CALLER',isolation:'NOT_ISOLATED'}}),
    observe:async function*(id){const result=await outcomes.get(id);if(result?.kind==='FINISHED')for(const event of result.events)yield event;},
    collect:async(id)=>{const result=await outcomes.get(id);return NormalizedResultSchema.parse({runId:id,exitCode:result?.kind==='FINISHED'?result.exitCode??-1:-1,durationMs:result?.kind==='FINISHED'?result.durationMs:0,outputSummary:result?.kind==='FINISHED'?result.processOutcome:'NOT_LAUNCHED',completedAt:new Date().toISOString()});},
    attachObserver:(id,observer)=>{observers.set(id,observer);},outcome:async id=>{const result=await outcomes.get(id);outcomes.delete(id);prepared.delete(id);return result??{kind:'NOT_LAUNCHED',code:'UNKNOWN_RUN'};},cancel:async(id)=>CancelReceiptSchema.parse({runId:id,cancelledAt:new Date().toISOString(),acknowledged:hosts.has(id),processTerminated:await hosts.get(id)?.cancel(id)??false,reason:'USER_CANCEL_REQUESTED'})};
}
