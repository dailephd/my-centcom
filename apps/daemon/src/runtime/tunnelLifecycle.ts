import { createHash, randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from 'node:fs';
import { join, normalize } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createWindowsJobSupervisor, type WindowsJobSupervisor, type SupervisedChild } from './windows/windowsJobSupervisor.js';
import { readPrivateGatewayFile } from '../bootstrap/gatewayConfiguration.js';
import { unprotectPowerShellSecret } from '../storage/protectedSecrets.js';
import type { DiagnosticLog } from '../storage/diagnosticLog.js';
import type { ExecutionTelemetry, RunTelemetryHandle } from '../storage/executionTelemetry.js';

export const TUNNEL_CLIENT_SHA256 = '92812d43cbbf030f2bee30d9ad1bef26884dcf12d2ccaefc60c40fa8122501db';
export interface TunnelStatus { state: 'STARTING'|'LOCAL_READY'|'OFFLINE'|'STOPPED'; delivery: 'NOT_VERIFIED'; poll: 'NOT_VERIFIED'|'OBSERVED'; attempts: number }
export interface TunnelHandle { snapshot(): TunnelStatus; close(): Promise<void> }
type TrustedDependencies = { supervisor?: WindowsJobSupervisor; credential?: () => string; health?: (url: string) => Promise<{ready:boolean;pollObserved:boolean}> };
/** Infrastructure helper only; no tool executor. Uses the existing kill-on-parent-pipe-close Windows Job owner.
 * Existing durable execution telemetry precedes launch and bounds/redacts stream lines; no raw log file. */
export async function startTunnelLifecycle(input: {projectRoot:string;dataRoot:string;gatewayPort:number;browserPort:number;tunnelId:string;issuerOrigin?:string;diag:DiagnosticLog;telemetry:ExecutionTelemetry}, trusted:TrustedDependencies = {}): Promise<TunnelHandle> {
  const {projectRoot,dataRoot,diag} = input;
  if (input.gatewayPort === input.browserPort || !Number.isInteger(input.gatewayPort) || input.gatewayPort < 1 || input.gatewayPort > 65535 || !/^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$/.test(input.tunnelId)) throw new Error('TUNNEL_CONFIGURATION_INVALID');
  const exe=join(projectRoot,'.switchyard-dev','tools','tunnel-client-0.0.20','tunnel-client.exe');
  if (!lstatSync(exe).isFile() || lstatSync(exe).isSymbolicLink() || realpathSync.native(exe).toLowerCase()!==normalize(exe).toLowerCase() || createHash('sha256').update(readFileSync(exe)).digest('hex')!==TUNNEL_CLIENT_SHA256) throw new Error('TUNNEL_CLIENT_UNVERIFIED');
  const supervisor=trusted.supervisor ?? await (async()=>{
    // Same pinned build verifier used by provisionedExecution; never downloads/builds a helper at startup.
    const build = await import(pathToFileURL(join(projectRoot,'apps/daemon/src/runtime/windows/buildSupervisor.mjs')).href) as {verifyBuild():{helperPath:string;helperSha256:string}};
    const verified = build.verifyBuild();
    return createWindowsJobSupervisor({helperPath:verified.helperPath,helperSha256:verified.helperSha256});
  })();
  await supervisor.verifyHelper();
  const secret=(trusted.credential ?? (()=>unprotectPowerShellSecret(readPrivateGatewayFile(dataRoot,'keys/tunnel-runtime.dpapi'))))();
  if (!secret || secret.length>4096 || /[\r\n\0]/.test(secret)) throw new Error('TUNNEL_CREDENTIAL_INVALID');
  const runtime=join(dataRoot,'run');mkdirSync(runtime,{recursive:true});
  const generation=randomBytes(12).toString('hex');
  const profile=join(runtime,`tunnel-production-${generation}.yaml`);
  let healthFile='';
  const record=join(runtime,'tunnel-runtime.json');
  let state:TunnelStatus={state:'STARTING',delivery:'NOT_VERIFIED',poll:'NOT_VERIFIED',attempts:0};
  let child:SupervisedChild|undefined; let stopped=false; let exited=true; let checking=false;
  let execution:RunTelemetryHandle|undefined;
  let timer:NodeJS.Timeout|undefined;
  const audit=(event:string,bytes?:number)=>{
    diag.info('DAEMON','tunnel.lifecycle',event,{outcome:'OK',...(bytes===undefined?{}:{meta:{bytes}})});
    input.telemetry.assertWritable();
    execution?.stage(event);
    if (diag.writeFailures) throw new Error('TUNNEL_AUDIT_UNAVAILABLE');
  };
  const publish=()=>{
    const tmp=record+'.'+generation+'.tmp';
    writeFileSync(tmp,JSON.stringify({schemaVersion:1,daemonPid:process.pid,generation,gatewayPort:input.gatewayPort,helperPid:child?.helperPid??null,correlationId:execution?.correlationId,...state}),{mode:0o600});renameSync(tmp,record);
  };
  const launch=()=>{
    execution=undefined;
    audit('TUNNEL_LAUNCH_INTENT'); // fail closed before a process exists
    state={state:'STARTING',delivery:'NOT_VERIFIED',poll:'NOT_VERIFIED',attempts:state.attempts+1};publish();
    execution=input.telemetry.begin({subjectKind:'TUNNEL',runId:`service.tunnel.${generation}.${state.attempts}`,driver:'tunnel-client',outputProfile:null,pluginId:'infrastructure.tunnel',operationId:'private-mcp-transport',executableSha256:TUNNEL_CLIENT_SHA256,manifestFingerprint:TUNNEL_CLIENT_SHA256,config:{gatewayPort:input.gatewayPort,identity:'CALLER_TOKEN',secrets:'environment-only'},prompt:secret});
    healthFile=join(runtime,`tunnel-health-${generation}-${state.attempts}.url`);
    const systemRoot=process.env.SystemRoot ?? process.env.WINDIR;
    if (!systemRoot) throw new Error('TUNNEL_ENVIRONMENT_INVALID');
    // JSON is a YAML subset. Explicit config bypasses all default/global profiles.
    writeFileSync(profile,JSON.stringify({config_version:1,control_plane:{base_url:'https://api.openai.com',tunnel_id:input.tunnelId,api_key:'env:CONTROL_PLANE_API_KEY'},
      health:{listen_addr:'127.0.0.1:0',url_file:healthFile},admin_ui:{open_browser:false},log:{format:'json',level:'info'},
      // The fixed C10 loopback HTTP metadata source needs registration in v0.0.20.
      // No arbitrary targets are configured; issuer/resource discovery stays HTTPS.
      harpoon:{allow_plaintext_http:true},
      mcp:{server_urls:[{channel:'main',url:`http://127.0.0.1:${input.gatewayPort}/mcp`}],...(input.issuerOrigin?{oauth_trusted_origins:[input.issuerOrigin]}:{})}}),{mode:0o600});
    const args=['run','--config',profile];
    const spec={exe,sha256:TUNNEL_CLIENT_SHA256,cwd:projectRoot,args,env:{SystemRoot:systemRoot,WINDIR:systemRoot,TEMP:runtime,TMP:runtime,CONTROL_PLANE_API_KEY:secret}};
    supervisor.checkLaunchRequest(spec);child=supervisor.spawn(spec);exited=false;
    let bytes=0;let launched=false;
    for(const [name,stream] of [['stdout',child.stdout],['stderr',child.stderr]] as const) stream.on('data',(chunk:Buffer)=>{
      bytes+=chunk.length;
      try {audit('TUNNEL_OUTPUT_REDACTED',chunk.length);execution?.observer.chunk(name,chunk);if(bytes>4*1024*1024) throw new Error();}
      catch {child?.kill('SIGKILL');state.state='OFFLINE';}
    });
    child.once('spawn',()=>{launched=true;try{audit('TUNNEL_PROCESS_STARTED');publish();}catch{child?.kill('SIGKILL');}});
    const ended=(code?:number|null)=>{exited=true;state.state=stopped?'STOPPED':'OFFLINE';try{audit('TUNNEL_PROCESS_ENDED');execution?.finish({lifecycleState:stopped?'CANCELLED':'FAILED',observed:launched?{kind:'FINISHED',processOutcome:stopped?'CANCELLED':'PROCESS_EXIT_FAILURE',processLaunched:true,exitCode:typeof code==='number'?code:null,treeTerminated:null,childTokenVerified:false,stdinStatus:null,hasFinalMessage:false,unparsedLines:0}:{kind:'NOT_LAUNCHED',code:'TUNNEL_START_FAILED'}});publish();}catch{/* retain last confirmed state */}};
    child.once('close',ended);child.once('error',ended);publish();
  };
  const health=trusted.health ?? (async(url:string)=>{
    const response=await fetch(url+'/readyz',{redirect:'error',signal:AbortSignal.timeout(1500)});
    await response.body?.cancel();
    const detail=await fetch(url+'/health?details=true',{redirect:'error',signal:AbortSignal.timeout(1500)});
    if(!detail.ok||!detail.body)throw new Error('TUNNEL_HEALTH_UNAVAILABLE');
    const reader=detail.body.getReader();const chunks:Uint8Array[]=[];let bytes=0;
    try{for(;;){const part=await reader.read();if(part.done)break;bytes+=part.value.length;if(bytes>65536)throw new Error('TUNNEL_HEALTH_BOUNDS');chunks.push(part.value);}}finally{await reader.cancel().catch(()=>undefined);}
    const snapshot=JSON.parse(Buffer.concat(chunks).toString('utf8'));
    return {ready:response.status===200&&snapshot.schema_version===1&&snapshot.ready===true,
      pollObserved:snapshot.schema_version===1&&snapshot.components?.['control-plane']?.status==='ok'};
  });
  const check=async()=>{
    if(stopped||checking)return;checking=true;
    try {
      if(exited){ if(state.attempts<3)launch();return; }
      if(!existsSync(healthFile))return;
      const st=lstatSync(healthFile);if(!st.isFile()||st.isSymbolicLink()||st.size>256)throw new Error();
      const url=readFileSync(healthFile,'utf8').trim();if(!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(url))throw new Error();
      const observed=await health(url);if(stopped||exited)return;
      const next=observed.ready?'LOCAL_READY':'OFFLINE',poll=observed.pollObserved?'OBSERVED':'NOT_VERIFIED';
      if(state.state!==next||state.poll!==poll){state.state=next;state.poll=poll;audit(observed.ready?'TUNNEL_LOCAL_READY':'TUNNEL_NOT_READY');publish();}
    }catch{state.state='OFFLINE';state.poll='NOT_VERIFIED';try{publish();}catch{child?.kill('SIGKILL');}}
    finally{checking=false;}
  };
  try {launch();timer=setInterval(()=>void check(),5000);timer.unref();} catch(e){child?.kill('SIGKILL');throw e;}
  return {snapshot:()=>({...state}),close:async()=>{
    if(stopped)return;stopped=true;if(timer)clearInterval(timer);
    if(child&&!exited){child.kill();await new Promise<void>(resolve=>{
      let force:NodeJS.Timeout|undefined;
      const timeout=setTimeout(()=>{child?.kill('SIGKILL');force=setTimeout(resolve,3000);},3000);
      const done=()=>{clearTimeout(timeout);if(force)clearTimeout(force);resolve();};
      child!.once('close',done);child!.once('error',done);
    });}
    state.state=exited?'STOPPED':'OFFLINE';try{audit(exited?'TUNNEL_STOPPED':'TUNNEL_STOP_NOT_VERIFIED');publish();}catch{/* never allow persistence failure to prevent kill */}
  }};
}
