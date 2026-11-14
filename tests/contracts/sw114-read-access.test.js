import {test} from 'node:test';
import assert from 'node:assert/strict';
import {RemoteCliExecution} from '../../apps/daemon/dist/runs/remoteCliExecution.js';
import {createGatewayServer} from '../../apps/daemon/dist/transports/mcp/gatewayServer.js';
import {GatewayInputs} from '../../packages/contracts/dist/gateway.js';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';
import {SqliteLedger} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {resolve} from 'node:path';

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

test('v18 audit migration preserves receipts and immutability; real SQLite accepts preflight audit without a run',async()=>{
 const path=resolve('.switchyard-dev/cache','sw114-audit-'+randomUUID()+'.db');
 let ledger=new SqliteLedger(path);const principal=ledger.remotePrincipal('https://issuer.test','audit-fixture',0);ledger.appendGatewayAudit(principal.principalId,'catalog','ALLOW','a'.repeat(64),'2026-11-14T00:00:00.000Z');ledger.close();
 let raw=new DatabaseSync(path);
 const receipt=raw.prepare('SELECT * FROM gateway_audit').all();
 raw.exec("DROP TABLE gateway_audit;CREATE TABLE gateway_audit(sequence INTEGER PRIMARY KEY,principal_id TEXT NOT NULL REFERENCES principals(principal_id),operation TEXT NOT NULL CHECK(operation IN ('catalog','read_documentation','run_read','run_action','get_run','read_result','cancel_run')),decision TEXT NOT NULL CHECK(decision IN ('ALLOW','DENY')),content_sha256 TEXT NOT NULL CHECK(length(content_sha256)=64),occurred_at TEXT NOT NULL);CREATE TRIGGER gateway_audit_immutable BEFORE UPDATE ON gateway_audit BEGIN SELECT RAISE(ABORT,'AUDIT_IMMUTABLE'); END;CREATE TRIGGER gateway_audit_no_delete BEFORE DELETE ON gateway_audit BEGIN SELECT RAISE(ABORT,'AUDIT_IMMUTABLE'); END;PRAGMA user_version=18;");
 const old=receipt[0];raw.prepare('INSERT INTO gateway_audit VALUES(?,?,?,?,?,?)').run(old.sequence,old.principal_id,old.operation,old.decision,old.content_sha256,old.occurred_at);
 assert.throws(()=>raw.prepare('INSERT INTO gateway_audit VALUES(2,?,?,?,?,?)').run(principal.principalId,'check_read_access','DENY','b'.repeat(64),'2026-11-14T00:00:01.000Z'),/CHECK/);raw.close();
 ledger=new SqliteLedger(path);const f=fixture();f.p.principalId=principal.principalId;
 try{
 const server=createGatewayServer({ledger,authority:{authenticateRemote:async()=>f.p,readAccessDisclosureDeadline:()=>f.time+100000},execution:f.remote,now:()=>f.time});
 const result=(await server.handle('tools/call',{name:'check_read_access',arguments:input},f.p,'fixture')).result;
 assert.equal(result.isError,false);assert.equal(result.structuredContent.data.ready,true);
 raw=new DatabaseSync(path);assert.equal(raw.prepare('PRAGMA user_version').get().user_version,19);assert.deepEqual(raw.prepare('SELECT * FROM gateway_audit WHERE sequence=1').all(),receipt);assert.equal(raw.prepare("SELECT count(*) n FROM gateway_audit WHERE operation='check_read_access'").get().n,1);assert.equal(raw.prepare('SELECT count(*) n FROM run_intents').get().n,0);assert.deepEqual(raw.prepare('PRAGMA foreign_key_check').all(),[]);
 assert.throws(()=>raw.exec("UPDATE gateway_audit SET decision='DENY'"),/AUDIT_IMMUTABLE/);assert.throws(()=>raw.exec('DELETE FROM gateway_audit'),/AUDIT_IMMUTABLE/);raw.close();
 }finally{ledger.close();}
});
