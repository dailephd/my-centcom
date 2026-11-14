import {test} from 'node:test';
import assert from 'node:assert/strict';
import {RemoteCliExecution} from '../../apps/daemon/dist/runs/remoteCliExecution.js';
import {createGatewayServer} from '../../apps/daemon/dist/transports/mcp/gatewayServer.js';
import {GatewayInputs} from '../../packages/contracts/dist/gateway.js';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';

const input={schemaVersion:1,project_id:'project.fixture',tool_id:'plugin.fixture',operation_id:'op.read'};
function fixture(){
 const time=Date.now(),p={principalId:'remote.fixture',epoch:0,expiresAt:time+600000,scopes:['centcom:run_read'],issuer:'https://issuer.test',subject:'fixture',audience:'https://gateway.test',revocationChecked:true};
 const record={projectId:input.project_id,toolId:input.tool_id,state:'REVIEWED',enabled:true,qualification:'QUALIFIED',executionProfile:'TRUSTED_INSTALLED_CLI_CALLER',qualifiedOperations:['op.read'],manifestJson:JSON.stringify({schemaVersion:1,id:'plugin.fixture',kind:'command',name:'Fixture',version:'1.0.0',description:'Fixture',state:'registered',operations:{'op.read':{id:'op.read',name:'Read',description:'Read',effectClass:'read',inputSchema:{type:'object',additionalProperties:false},executablePolicy:{executable:'fixture.exe',args:[],allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},timeoutMs:1000,outputBounds:{maxOutputBytes:1024},projectCwdRequired:true}}})};
 let identity='VERIFIED',consent={scope:{expiresAt:new Date(time+120000).toISOString()}},auditFailure=false,launcher=true,disclosure=time+100000;
 const ledger={getRemotePrincipal:()=>({enabled:true,epoch:0}),verifyCodingChain:()=>({ok:true}),installedCliRegistrations:()=>[record],appendGatewayAudit(){if(auditFailure)throw Error('disk');}};
 const remote=new RemoteCliExecution({ledger,installed:{inspect:async()=>({identity,record})},projectRoot:'.',dataRoot:'.',telemetry:{assertWritable(){if(auditFailure)throw Error('disk');}},checkLauncher:async()=>launcher,now:()=>time});
 remote.authority.currentConsent=()=>consent;
 const server=createGatewayServer({ledger,authority:{authenticateRemote:async()=>p,readAccessDisclosureDeadline:()=>disclosure},execution:remote,now:()=>time});
 const call=()=>server.handle('tools/call',{name:'check_read_access',arguments:input},p,'fixture');
 return {time,p,record,remote,server,call,setIdentity:v=>identity=v,setConsent:v=>consent=v,setAudit:v=>auditFailure=v,setLauncher:v=>launcher=v,setDisclosure:v=>disclosure=v};
}
test('readiness is bound to authenticated principal, bounded by earliest deadline, and never reserves or launches',async()=>{
 const f=fixture();f.remote.request=()=>assert.fail('execution request');f.remote.authority.admit=()=>assert.fail('launch lease');
 const r=(await f.call()).result;assert.equal(r.isError,false);assert.equal(r.structuredContent.data.ready,true);assert.equal(r.structuredContent.data.expiresAt,new Date(f.time+100000).toISOString());assert.match(r.structuredContent.data.principalBinding,/^[a-f0-9]{64}$/);assert.doesNotMatch(JSON.stringify(r),/remote.fixture|grant\.|[A-Z]:\\/);
 assert.equal(GatewayInputs.check_read_access.safeParse({...input,principal_id:'other'}).success,false);
});
for(const [label,change,category] of [
 ['missing grant',f=>f.setConsent(undefined),'CONSENT'],['expired consent',f=>f.setConsent(undefined),'CONSENT'],['revoked consent',f=>f.setConsent(undefined),'CONSENT'],
 ['wrong project',f=>f.record.projectId='project.other','REGISTRATION'],['wrong tool',f=>f.record.toolId='plugin.other','REGISTRATION'],['wrong operation',f=>f.record.qualifiedOperations=[],'REGISTRATION'],
 ['wrong profile',f=>f.record.executionProfile='OTHER','REGISTRATION'],['changed executable',f=>f.setIdentity('STALE'),'REGISTRATION'],['disabled',f=>f.record.enabled=false,'REGISTRATION'],
 ['audit failure',f=>f.setAudit(true),'AUDIT_UNAVAILABLE'],['launcher unavailable',f=>f.setLauncher(false),'CAPABILITY'],['missing disclosure',f=>f.setDisclosure(undefined),'DISCLOSURE'],['expiring disclosure',f=>f.setDisclosure(f.time+10000),'NOT_READY_EXPIRING'],['expiring consent',f=>f.setConsent({scope:{expiresAt:new Date(f.time+10000).toISOString()}}),'NOT_READY_EXPIRING']
])test(label,async()=>{const f=fixture();change(f);const r=(await f.call()).result;if(category==='AUDIT_UNAVAILABLE')assert.equal(r.structuredContent.details.reason,category);else{assert.equal(r.structuredContent.data.ready,false);assert.equal(r.structuredContent.data.category,category);}});
test('missing OAuth READ scope refuses without checking local authority',async()=>{const f=fixture();f.p.scopes=[];f.remote.checkReadAccess=()=>assert.fail('local check');assert.equal((await f.call()).result.structuredContent.details.reason,'DENIED');});
test('revocation after successful observation still refuses execution admission',async()=>{const f=fixture();assert.equal((await f.call()).result.structuredContent.data.ready,true);f.setConsent(undefined);assert.equal(await f.remote.authorized('run_read',{...input,arguments:{},request_id:'req.revoked'},f.p),false);});

test('real HTTP MCP boundary challenges missing READ scope and returns typed local refusal after OAuth succeeds',async()=>{
 const f=fixture();f.p.scopes=[];
 const app=createDaemonApp({mode:'gateway',dependencies:{authority:{authenticateRemote:async()=>f.p,readAccessDisclosureDeadline:()=>f.time+100000},ledger:{appendGatewayAudit(){}},execution:f.remote,resourceMetadata:{resource:'https://gateway.test/mcp',authorization_servers:['https://issuer.test'],scopes_supported:['centcom:catalog','centcom:read_documentation','centcom:run_read'],bearer_methods_supported:['header']}}});
 let id=0,session={};const post=(method,params)=>app.inject({method:'POST',url:'/mcp',headers:{authorization:'Bearer fixture','content-type':'application/json',accept:'application/json, text/event-stream',...session},payload:{jsonrpc:'2.0',...(method.startsWith('notifications/')?{}:{id:++id}),method,params}});
 try{
 const init=await post('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'fixture',version:'1'}});session={'mcp-session-id':init.headers['mcp-session-id'],'mcp-protocol-version':init.json().result.protocolVersion};await post('notifications/initialized',{});
 const missing=(await post('tools/call',{name:'check_read_access',arguments:input})).json().result;
 assert.equal(missing.isError,true);assert.match(missing._meta['mcp/www_authenticate'][0],/insufficient_scope.*centcom:run_read/);
 f.p.scopes=['centcom:run_read'];f.setConsent(undefined);
 const local=(await post('tools/call',{name:'check_read_access',arguments:input})).json().result;
 assert.equal(local.isError,false);assert.equal(local.structuredContent.data.category,'CONSENT');assert.equal(local._meta,undefined);
 }finally{await app.close();}
});
