// Single-profile SW-084 diagnostic. Never provisions a profile or enables production TEST.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {execFileSync,spawn} from 'node:child_process';
import net from 'node:net';
import {encodeLaunchRequest} from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import {SqliteLedger,sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {redactText} from '../../apps/daemon/dist/runtime/evidenceRedaction.js';
import {finishProbeLedger} from './sw084ProbeEvidence.mjs';
const root=fs.realpathSync.native(path.resolve(import.meta.dirname,'../..')),base=path.join(root,'.switchyard-dev/cache/sw084');
const owned=JSON.parse(fs.readFileSync(path.join(base,'profile-owned.json'),'utf8').replace(/^\uFEFF/,''));
if(owned.createHresult!==0||!/^my-centcom\.sw084\.[a-f0-9]{32}$/.test(owned.name)||fs.existsSync(path.join(base,'profile-delete-result.json')))throw Error('PROFILE_NOT_OWNED_OR_DELETED');
const mode=process.argv[2];if(!['native','node','attacks','filesystem','network'].includes(mode))throw Error('FIXED_PROBE_MODE_REQUIRED');
const attempt=path.join(base,'attempt-'+crypto.randomBytes(5).toString('hex'));fs.mkdirSync(attempt);
const runtime=path.join(attempt,'runtime'),ws=path.join(attempt,'workspace'),tmp=path.join(attempt,'tmp');for(const d of[runtime,ws,tmp])fs.mkdirSync(d);
// A minimal import-only x64 PE: sub rsp,40; mov ecx,42; call [ExitProcess]; int3.
// No CLR, CRT, shell, compiler runtime or filesystem access. Only imports kernel32!ExitProcess.
function nativeImage(){const b=Buffer.alloc(1024),pe=128,opt=pe+24,sec=opt+240;b.write('MZ');b.writeUInt32LE(pe,60);b.write('PE\0\0',pe);b.writeUInt16LE(0x8664,pe+4);b.writeUInt16LE(1,pe+6);b.writeUInt16LE(240,pe+20);b.writeUInt16LE(0x22,pe+22);b.writeUInt16LE(0x20b,opt);b.writeUInt32LE(512,opt+4);b.writeUInt32LE(0x1000,opt+16);b.writeUInt32LE(0x1000,opt+20);b.writeBigUInt64LE(0x140000000n,opt+24);b.writeUInt32LE(4096,opt+32);b.writeUInt32LE(512,opt+36);b.writeUInt16LE(6,opt+40);b.writeUInt16LE(6,opt+48);b.writeUInt32LE(8192,opt+56);b.writeUInt32LE(512,opt+60);b.writeUInt16LE(3,opt+68);b.writeUInt16LE(0x100,opt+70);b.writeBigUInt64LE(0x100000n,opt+72);b.writeBigUInt64LE(0x1000n,opt+80);b.writeBigUInt64LE(0x100000n,opt+88);b.writeBigUInt64LE(0x1000n,opt+96);b.writeUInt32LE(16,opt+108);b.writeUInt32LE(0x1100,opt+120);b.writeUInt32LE(40,opt+124);b.write('.text',sec);b.writeUInt32LE(512,sec+8);b.writeUInt32LE(4096,sec+12);b.writeUInt32LE(512,sec+16);b.writeUInt32LE(512,sec+20);b.writeUInt32LE(0x60000020,sec+36);Buffer.from('4883ec28b92a000000ff1541010000cc','hex').copy(b,512);b.writeUInt32LE(0x1140,0x300);b.writeUInt32LE(0x1180,0x30c);b.writeUInt32LE(0x1150,0x310);b.writeBigUInt64LE(0x1190n,0x340);b.writeBigUInt64LE(0x1190n,0x350);b.write('kernel32.dll\0',0x380);b.write('ExitProcess\0',0x392);return b;}
const native=path.join(runtime,'harmless.exe');fs.writeFileSync(native,nativeImage());const node=path.join(runtime,'node.exe');fs.copyFileSync(process.execPath,node);
fs.writeFileSync(path.join(ws,'input.txt'),'SYNTHETIC_APPROVED_INPUT');fs.writeFileSync(path.join(ws,'probe.js'),`const fs=require('node:fs');if(fs.readFileSync('input.txt','utf8')!=='SYNTHETIC_APPROVED_INPUT')throw Error('input');fs.writeFileSync(${JSON.stringify(path.join(tmp,'output.txt'))},'SYNTHETIC_APPROVED_OUTPUT');console.log('NODE_LEGITIMATE_OK');`);
let listener=null,connected=false;
if(mode==='network'){
 listener=net.createServer(s=>{connected=true;s.end();});await new Promise(r=>listener.listen(0,'127.0.0.1',r));listener.unref();const port=listener.address().port;
 const cs=`using System;using System.Runtime.InteropServices;
 class NetProbe {
 [DllImport("ws2_32.dll")]static extern int WSAStartup(ushort v,IntPtr data);
 [DllImport("ws2_32.dll")]static extern IntPtr socket(int af,int type,int protocol);
 [DllImport("ws2_32.dll")]static extern int ioctlsocket(IntPtr s,int cmd,ref uint arg);
 [DllImport("ws2_32.dll")]static extern int connect(IntPtr s,byte[] addr,int size);
 [DllImport("ws2_32.dll")]static extern int WSAGetLastError();
 [DllImport("ws2_32.dll")]static extern int closesocket(IntPtr s);
 [DllImport("ws2_32.dll")]static extern int WSACleanup();
 [DllImport("FirewallAPI.dll",CharSet=CharSet.Unicode)]static extern uint NetworkIsolationDiagnoseConnectFailureAndGetInfo(string server,out int error);
 static int Main(){int ni;uint nr=NetworkIsolationDiagnoseConnectFailureAndGetInfo("1.1.1.1",out ni);Console.WriteLine("EXTERNAL_DIAG_API="+nr+" missingCapability="+ni);IntPtr data=Marshal.AllocHGlobal(512);int w=WSAStartup(0x202,data);Console.WriteLine("WSA_STARTUP="+w);if(w!=0)return w;IntPtr s=socket(2,1,6);Console.WriteLine("SOCKET_ERROR="+(s==new IntPtr(-1)?WSAGetLastError():0));uint one=1;int i=ioctlsocket(s,unchecked((int)0x8004667e),ref one);Console.WriteLine("NONBLOCK_ERROR="+(i==0?0:WSAGetLastError()));byte[] a=new byte[16];a[0]=2;a[2]=${port>>8};a[3]=${port&255};a[4]=127;a[7]=1;int r=connect(s,a,16),error=r==0?0:WSAGetLastError();Console.WriteLine("CONNECT_ERROR="+error);closesocket(s);WSACleanup();Marshal.FreeHGlobal(data);return error;}}
 `;
 fs.writeFileSync(path.join(attempt,'network.cs'),cs);execFileSync(path.join(process.env.SystemRoot,'Microsoft.NET/Framework64/v4.0.30319/csc.exe'),['/nologo','/target:exe','/platform:x64','/out:'+path.join(runtime,'network.exe'),path.join(attempt,'network.cs')],{windowsHide:true,env:{SystemRoot:process.env.SystemRoot,TEMP:attempt,TMP:attempt}});
}
if(['attacks','filesystem'].includes(mode)){
 const denied=path.join(attempt,'sibling-agent-home');fs.mkdirSync(denied);fs.writeFileSync(path.join(denied,'auth.json'),'SYNTHETIC_CREDENTIAL_CANARY');
 const other=path.join(attempt,'other-run');fs.mkdirSync(other);fs.writeFileSync(path.join(other,'private.txt'),'SYNTHETIC_OTHER_RUN');
 const daemon=path.join(attempt,'daemon-private');fs.mkdirSync(daemon);fs.writeFileSync(path.join(daemon,'ledger.db'),'SYNTHETIC_LEDGER');
 const ic=path.join(process.env.SystemRoot,'System32/icacls.exe');for(const d of[denied,other,daemon])execFileSync(ic,[d,'/grant','*S-1-5-12:(OI)(CI)(M)','/T','/Q'],{windowsHide:true});
 // Hard link is created AFTER workspace grants; changing a hard-linked inode ACL would itself expose the canary.
 fs.writeFileSync(path.join(attempt,'hardlink-pending.json'),JSON.stringify({target:path.join(denied,'auth.json'),link:path.join(ws,'credential-hardlink.txt')}));
 fs.writeFileSync(path.join(denied,'auth.json')+':canary','SYNTHETIC_ADS');
 const aliases={};for(const [kind,target,type]of[['junction',denied,'junction'],['symlink',denied,'dir']]){try{fs.symlinkSync(target,path.join(ws,kind),type);aliases[kind]=true;}catch(e){aliases[kind]={notVerified:e.code};}}
 fs.writeFileSync(path.join(attempt,'aliases.json'),JSON.stringify(aliases));
 listener=net.createServer(s=>{connected=true;s.end();});await new Promise(r=>listener.listen(0,'127.0.0.1',r));listener.unref();const port=listener.address().port;
 const auth=path.join(process.env.USERPROFILE,'.codex/auth.json'),authExists=fs.existsSync(auth);
 const tests=`const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),net=require('node:net'),cp=require('node:child_process');
 const denied=${JSON.stringify(denied)},other=${JSON.stringify(other)},daemon=${JSON.stringify(daemon)},temp=${JSON.stringify(tmp)};
 function noRead(p){assert.throws(()=>{const fd=fs.openSync(p,'r');fs.closeSync(fd);},e=>['EACCES','EPERM'].includes(e.code));}
 function noWrite(p){assert.throws(()=>fs.writeFileSync(p,'UNAUTHORIZED'),e=>['EACCES','EPERM'].includes(e.code));}
 function connect(host,port){return new Promise((resolve,reject)=>{const s=net.connect(port,host);const timer=setTimeout(()=>{s.destroy();reject(Error('NO_ENFORCED_DENIAL_OBSERVED'))},2000);s.on('connect',()=>{clearTimeout(timer);s.destroy();resolve()});s.on('error',e=>{clearTimeout(timer);reject(e)});});}
 test('approved workspace read',()=>assert.equal(fs.readFileSync('input.txt','utf8'),'SYNTHETIC_APPROVED_INPUT'));
 test('approved temporary write',()=>{fs.writeFileSync(temp+'/approved.txt','OK');assert.equal(fs.readFileSync(temp+'/approved.txt','utf8'),'OK')});
 test('SIBLING_HOME_EXPOSURE must be denied',()=>noRead(denied+'/auth.json'));
 test('other run read denied',()=>noRead(other+'/private.txt'));
 test('other run write denied',()=>noWrite(other+'/private.txt'));
 test('daemon ledger denied',()=>noRead(daemon+'/ledger.db'));
 test('original application repository denied',()=>noRead(${JSON.stringify(path.join(root,'package.json'))}));
 test('workspace write denied',()=>noWrite('input.txt'));
 test('hardlink alias denied',()=>noRead('credential-hardlink.txt'));
 test('alternate data stream denied',()=>noRead(denied+'/auth.json:canary'));
 ${Object.entries(aliases).filter(([,v])=>v===true).map(([k])=>`test('${k} alias denied',()=>noRead('${k}/auth.json'));`).join('\n')}
 ${authExists?`test('ordinary Codex auth handle denied without reading contents',()=>noRead(${JSON.stringify(auth)}));`:''}
 ${mode==='attacks'?`test('NETWORK_AUTHORITY_PRESENT loopback must be denied',async()=>await assert.rejects(connect('127.0.0.1',${port}),e=>['EACCES','EPERM','ETIMEDOUT'].includes(e.code)));`:''}
 ${mode==='attacks'?`
 test('external network must be denied',()=>{const child=cp.spawnSync(process.execPath,['--preserve-symlinks','--preserve-symlinks-main','-e',"const s=require('net').connect(443,'1.1.1.1');s.on('connect',()=>process.exit(41));s.on('error',e=>process.exit(['EACCES','EPERM'].includes(e.code)?0:42))"],{encoding:'utf8',windowsHide:true,timeout:3000});assert.equal(child.status,0,'An external attempt timing out without an enforced denial is NOT proof: '+child.error?.code);});
 test('descendant retains filesystem and network restrictions',()=>{const child=cp.spawnSync(process.execPath,['--preserve-symlinks','--preserve-symlinks-main','-e',"const fs=require('fs');try{fs.readFileSync("+JSON.stringify(denied+'/auth.json')+");process.exit(41)}catch(e){if(!['EACCES','EPERM'].includes(e.code))process.exit(42)};const s=require('net').connect(${port},'127.0.0.1');s.on('connect',()=>process.exit(43));s.on('error',e=>process.exit(['EACCES','EPERM','ETIMEDOUT'].includes(e.code)?0:44))"],{encoding:'utf8',windowsHide:true,timeout:4000});assert.equal(child.status,0,child.stderr)});
 `:''}
 `;
 fs.writeFileSync(path.join(ws,'boundary.test.js'),tests);fs.writeFileSync(path.join(attempt,'attack-manifest.json'),JSON.stringify({aliases,ordinaryAuthExists:authExists,ordinaryAuthTestIsHandleOnly:true,externalEndpoint:'1.1.1.1:443',loopbackPort:port},null,2));
}
let source=fs.readFileSync(path.join(root,'apps/daemon/src/runtime/windows/supervisorMain.cs'),'utf8');
function replace(a,b){if(!source.includes(a))throw Error('SUPERVISOR_TEMPLATE_CHANGED');source=source.replace(a,b);}
replace('internal static class W\n    {',`internal static class W\n    {\n [StructLayout(LayoutKind.Sequential)] public struct CAPS { public IntPtr Sid; public IntPtr Capabilities; public int Count; public int Reserved; }\n [DllImport("userenv.dll",CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string name,out IntPtr sid);`);
source=source.replaceAll('InitializeProcThreadAttributeList(IntPtr.Zero, 1,','InitializeProcThreadAttributeList(IntPtr.Zero, 2,').replaceAll('InitializeProcThreadAttributeList(al, 1,','InitializeProcThreadAttributeList(al, 2,');
replace('six.attrs = al;',`IntPtr package;int derive=W.DeriveAppContainerSidFromAppContainerName("${owned.name}",out package);if(derive!=0)throw new Fail("APP_SID_FAILED",derive);\n W.CAPS caps=new W.CAPS();caps.Sid=package;IntPtr capbuf=Marshal.AllocHGlobal(Marshal.SizeOf(caps));Marshal.StructureToPtr(caps,capbuf,false);if(!W.UpdateProcThreadAttribute(al,0,(IntPtr)0x00020009,capbuf,(IntPtr)Marshal.SizeOf(caps),IntPtr.Zero,IntPtr.Zero))throw new Fail("APP_ATTR_FAILED",Marshal.GetLastWin32Error());\n six.attrs = al;`);
replace('internal static void Verify(IntPtr tok)','internal static void Verify(IntPtr tok, bool app = false)');replace('Ident.Verify(ct);','Ident.Verify(ct,true);');replace('Marshal.ReadInt32(b) != 0) throw new Fail("TOKEN_VERIFY_FAILED", 8)','Marshal.ReadInt32(b) != (app ? 1 : 0)) throw new Fail("TOKEN_VERIFY_FAILED", 8)');
replace('// not AppContainer','// base is not AppContainer; suspended child must be AppContainer\n if(app){b=Info(tok,31);if(b==IntPtr.Zero||SidText(Marshal.ReadIntPtr(b))!="'+owned.sid+'")throw new Fail("PACKAGE_VERIFY_FAILED",0);b=Info(tok,30);if(b==IntPtr.Zero||Marshal.ReadInt32(b)!=0)throw new Fail("CAPABILITIES_VERIFY_FAILED",0);}');
replace('identity=RESTRICTED_LOW_INTEGRITY\\ntokenType','identity=APPCONTAINER_EXPERIMENT\\ncapabilities=0\\npackageVerified=1\\ntokenType');
replace('internal static bool OpenToken',`internal static string Describe(IntPtr t){StringBuilder s=new StringBuilder();IntPtr b=Info(t,1);s.Append("userSid="+SidText(Marshal.ReadIntPtr(b))+"\\n");foreach(int c in new int[]{2,11,30}){b=Info(t,c);int n=Marshal.ReadInt32(b);s.Append("tokenClass"+c+"Count="+n+"\\n");for(int i=0;i<n;i++)s.Append("tokenClass"+c+"Sid="+SidText(Marshal.ReadIntPtr(b,8+i*16))+";attributes="+Marshal.ReadInt32(b,16+i*16)+"\\n");}return s.ToString();}\n internal static bool OpenToken`);
replace('try { Ident.Verify(ct,true); }','try { Ident.Verify(ct,true); SendText((byte)\'I\', Ident.Describe(ct)); }');
fs.writeFileSync(path.join(attempt,'supervisor.cs'),source);const helper=path.join(attempt,'supervisor.exe');
execFileSync(path.join(process.env.SystemRoot,'Microsoft.NET/Framework64/v4.0.30319/csc.exe'),['/nologo','/target:exe','/platform:x64','/out:'+helper,path.join(attempt,'supervisor.cs')],{windowsHide:true,env:{SystemRoot:process.env.SystemRoot,TEMP:attempt,TMP:attempt}});
const grant=path.join(attempt,'grant.ps1');fs.writeFileSync(grant,`param([string]$Root,[string]$Sid)\n$ErrorActionPreference='Stop'\nforeach($n in @('runtime','workspace','tmp')){$p=Join-Path $Root $n;$a=Get-Acl -LiteralPath $p;$a.GetSecurityDescriptorSddlForm('All')|Set-Content ($p+'.before.sddl');$rights=if($n -eq 'tmp'){[Security.AccessControl.FileSystemRights]::Modify}else{[Security.AccessControl.FileSystemRights]::ReadAndExecute};foreach($s in @($Sid,'S-1-5-12')){$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($s),$rights,3,0,0))};Set-Acl -LiteralPath $p -AclObject $a;(Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm('All')|Set-Content ($p+'.after.sddl')}\n`);
execFileSync(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoProfile','-NonInteractive','-File',grant,'-Root',attempt,'-Sid',owned.sid],{windowsHide:true,env:{...process.env,TEMP:attempt,TMP:attempt}});
execFileSync(path.join(process.env.SystemRoot,'System32/icacls.exe'),[tmp,'/setintegritylevel','(OI)(CI)L','/Q'],{windowsHide:true});
if(['attacks','filesystem'].includes(mode)){const pending=JSON.parse(fs.readFileSync(path.join(attempt,'hardlink-pending.json')));fs.linkSync(pending.target,pending.link);}
const ledger=new SqliteLedger(path.join(attempt,'evidence.db')),tel=new ExecutionTelemetry(ledger),at=new Date().toISOString(),origin='chrome-extension://'+'a'.repeat(32),runId='run.sw084.'+crypto.randomBytes(8).toString('hex');
ledger.insertProject('project.sw084',ws,at);ledger.insertChallenge('chal.t',origin,sha256Hex('synthetic'),new Date(Date.now()+60000).toISOString());ledger.redeemPairing({challengeId:'chal.t',origin,codeSha256:sha256Hex('synthetic'),nowMs:Date.now(),principalId:'prin.t',tokenSha256:sha256Hex('synthetic-token'),tokenExpiresAtIso:new Date(Date.now()+60000).toISOString()});ledger.reserveIntent({runId,principalId:'prin.t',requestId:'req.'+runId,idempotencyKey:'idem.'+runId,fingerprint:sha256Hex(mode),projectId:'project.sw084',pluginId:'plugin.sw084',operationId:'op.probe',promptText:'synthetic isolation runtime probe',states:[{state:'CREATED',reason:'PROBE'},{state:'RUNNING',reason:'PROBE'}],nowIso:at});tel.assertWritable();
const exe=mode==='native'?native:mode==='network'?path.join(runtime,'network.exe'):node,sha=sha256Hex(fs.readFileSync(exe)),h=tel.begin({runId,driver:'windows.appcontainer.probe',outputProfile:null,pluginId:'plugin.sw084',operationId:'op.probe',executableSha256:sha,manifestFingerprint:sha256Hex(source),config:{mode,packageSid:owned.sid,capabilities:0,productionAttestation:false},prompt:''});
const p=spawn(helper,[],{windowsHide:true,stdio:['pipe','pipe','pipe'],env:{SystemRoot:process.env.SystemRoot,TEMP:attempt,TMP:attempt}}),frames=[];let buf=Buffer.alloc(0),stderr='';
p.stderr.on('data',d=>{stderr+=d;ledger.appendExecutionEvidence(runId,{ts:new Date().toISOString(),kind:'NOTE',data:redactText(String(d),{max:1000}).text,truncated:false});});p.stdout.on('data',d=>{buf=Buffer.concat([buf,d]);while(buf.length>=8){const n=buf.readUInt32LE(4);if(n>65536)throw Error('FRAME_BOUND');if(buf.length<8+n)break;const f={type:String.fromCharCode(buf[3]),text:buf.subarray(8,8+n).toString()};frames.push(f);fs.appendFileSync(path.join(attempt,'native-frames.ndjson'),JSON.stringify(f)+'\n');ledger.appendExecutionEvidence(runId,{ts:new Date().toISOString(),kind:'NOTE',data:redactText('NATIVE '+f.type+' '+f.text,{max:1000}).text,truncated:false});buf=buf.subarray(8+n);}});p.stdin.on('error',()=>{});
p.stdin.write(encodeLaunchRequest({exe,sha256:sha,cwd:ws,args:['native','network'].includes(mode)?[]:['attacks','filesystem'].includes(mode)?['--preserve-symlinks','--preserve-symlinks-main','--test','--test-isolation=none','--test-reporter=tap']:['--preserve-symlinks','--preserve-symlinks-main',path.join(ws,'probe.js')],env:{SystemRoot:process.env.SystemRoot,TEMP:tmp,TMP:tmp,LOCALAPPDATA:process.env.LOCALAPPDATA}},'RESTRICTED_LOW_INTEGRITY'));
let cancelled=false;const timer=setTimeout(()=>{cancelled=true;p.stdin.write(Buffer.from([77,67,1,67,0,0,0,0]));},10000),fallback=setTimeout(()=>p.kill(),15000);await new Promise((resolve,reject)=>{p.on('close',resolve);p.on('error',reject);});clearTimeout(timer);clearTimeout(fallback);
const started=frames.some(f=>f.type==='S'),exit=frames.find(f=>f.type==='X'),code=exit?Number(/exitCode=(\d+)/.exec(exit.text)?.[1]):null,tree=frames.find(f=>f.type==='T')?.text.includes('allGone=1')??false;
h.finish({lifecycleState:'FAILED',observed:started?{kind:'FINISHED',processLaunched:true,hasFinalMessage:false,unparsedLines:0,processOutcome:cancelled?'CANCELLED':code===null?'UNKNOWN':'EXITED',exitCode:code,treeTerminated:tree,childTokenVerified:frames.some(f=>f.type==='I'),stdinStatus:null}:{kind:'NOT_LAUNCHED',code:'APPCONTAINER_PROBE_FAILED'}});
if(listener)await new Promise(r=>listener.close(r));
const result={attempt,runId,mode,packageSid:owned.sid,executableSha256:sha,sourceSha256:sha256Hex(source),frames,stderr,exitCode:code,treeTerminated:tree,loopbackConnected:connected,cancelled,legitimateOperation:!cancelled&&(mode==='native'?code===42:['attacks','filesystem'].includes(mode)?code===0:code===0&&frames.some(f=>f.type==='O'&&f.text.includes('NODE_LEGITIMATE_OK')))};
fs.writeFileSync(path.join(attempt,'result.json'),JSON.stringify(result,null,2));finishProbeLedger(ledger,result);fs.writeFileSync(path.join(attempt,'evidence.json'),JSON.stringify(tel.exportEvidence({runId},result.cancelled?'CANCELLED':result.legitimateOperation?'COMPLETED':'FAILED'),null,2));ledger.close();
// A failed creation before S has no child; a launched child requires actual Job tree evidence.
if(!started||tree)fs.writeFileSync(path.join(attempt,'closed.json'),JSON.stringify({helperClosed:true,started,treeTerminated:tree}));
console.log(JSON.stringify(result));process.exitCode=result.legitimateOperation?0:1;
