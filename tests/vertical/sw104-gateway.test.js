import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { mkdirSync, writeFileSync, realpathSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { startSecureDaemon } from '../../apps/daemon/dist/bootstrap/secureMain.js';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';

test('RSP-004 real secure daemon separates loopback listeners, persists remote revocation, and never launches disabled calls',async()=>{
 const root=realpathSync.native(resolve('.')), suffix=randomBytes(6).toString('hex');
 const scratch=join(root,'.switchyard-dev','cache','sw104','vertical-'+suffix);mkdirSync(scratch,{recursive:true});
 const exe=join(scratch,'fixture.exe');writeFileSync(exe,'INERT REGISTRATION; NEVER EXECUTE');
 const registry=createVerifiedCapabilityRegistry();
 const tool='plugin.vertical104',project='project.vertical104';
 const rec=await registry.register({executablePath:exe,manifestJson:JSON.stringify({schemaVersion:1,id:tool,kind:'command',name:'Fixture',version:'1.0.0',description:'reviewed',state:'registered',operations:{'op.read':{id:'op.read',name:'Read',description:'Read',effectClass:'read',inputSchema:{type:'object'},executablePolicy:{executable:'fixture.exe',args:[],allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},timeoutMs:1000,outputBounds:{maxOutputBytes:1024},projectCwdRequired:true}}})});
 const text='Local-only SW-104 sentinel '+suffix, digest=createHash('sha256').update(text).digest('hex');
 let remoteEpoch=0;
 const verifier={issuer:'https://fixture-issuer.example.test',audience:'https://fixture-gateway.example.test/mcp',async verify(token){return token==='test-only-credential'?{issuer:this.issuer,audience:this.audience,subject:'vertical-user',expiresAt:Date.now()+600000,scopes:['centcom:catalog','centcom:read_documentation'],epoch:remoteEpoch,revocationChecked:true}:undefined;}};
 let launched=0;
 const options={projectRoot:root,dataRoot:join(root,'.switchyard-data','sw104-'+suffix),approvedProject:{projectId:project,root},createRunLauncher:()=>({launch(){launched++;},async cancel(){launched++;return 'NOT_EXECUTING';}}),gateway:{verifier,registry,reviews:[{toolId:tool,manifestFingerprint:rec.manifestFingerprint,installedVersion:'1.0.0',displayName:'Reviewed vertical fixture',documentation:[{section:'overview',text,sha256:digest,sourceVersion:'1.0.0'}]}]}};
 let d=await startSecureDaemon(options);
 const basic={authorization:'Bearer test-only-credential',accept:'application/json, text/event-stream','content-type':'application/json'};
 const post=async(body,headers=basic)=>{const r=await fetch(d.gateway.url+'/mcp',{method:'POST',headers,body:JSON.stringify(body)});const raw=await r.text();return {status:r.status,headers:r.headers,body:raw,json:raw?JSON.parse(raw):undefined};};
 let seq=0;
 const init=async()=>{const r=await post({jsonrpc:'2.0',id:++seq,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'fixture',version:'1'}}});assert.equal(r.status,200);const h={...basic,'mcp-session-id':r.headers.get('mcp-session-id'),'mcp-protocol-version':'2025-11-25'};assert.equal((await post({jsonrpc:'2.0',method:'notifications/initialized'},h)).status,202);return h;};
 const call=(name,args,h)=>post({jsonrpc:'2.0',id:++seq,method:'tools/call',params:{name,arguments:args}},h);
 try{
  assert.notEqual(d.port,d.gateway.port);assert.equal(d.app.server.address().address,'127.0.0.1');assert.equal(d.gateway.app.server.address().address,'127.0.0.1');
  for(const path of ['/v1/health','/v1/pairing/complete','/v1/runs','/v1/workflow/tasks'])assert.equal((await fetch(d.gateway.url+path,{headers:basic})).status,404);
  const chromeOrigin='chrome-extension://'+'b'.repeat(32), challenge=d.authority.issuePairingChallenge(chromeOrigin);
  const pair=await fetch(d.url+'/v1/pairing/complete',{method:'POST',headers:{origin:chromeOrigin,'content-type':'application/json'},body:JSON.stringify({schemaVersion:1,challengeId:challenge.challengeId,code:challenge.code})});assert.equal(pair.status,200);
  const principal=await d.authority.authenticateRemote(verifier,'test-only-credential');
  for(const scope of ['catalog','read_documentation'])d.authority.grantRemoteDisclosure(principal.principalId,project,tool,scope,new Date(Date.now()+600000));
  const h=await init();
  const cat=await call('catalog',{schemaVersion:1},h);assert.equal(cat.json.result.structuredContent.data.tools[0].toolId,tool);assert.ok(!cat.body.includes(exe));
  assert.equal((await call('read_documentation',{schemaVersion:1,tool_id:tool},h)).json.result.structuredContent.data.text,text);
  for(const name of ['run_read','run_action','get_run','read_result','cancel_run']){const args=name.startsWith('run_')?{schemaVersion:1,tool_id:tool,project_id:project,operation_id:'op.read',arguments:{},request_id:'req.disabled'}:{schemaVersion:1,run_id:'run.none'};assert.equal((await call(name,args,h)).json.result.structuredContent.details.reason,'NOT_IMPLEMENTED');}
  assert.equal(launched,0);
  d.ledger.revokeRemoteEpoch(principal.principalId);assert.equal((await call('catalog',{schemaVersion:1},h)).status,401);
  await d.close();d=await startSecureDaemon(options);
  assert.equal(d.ledger.getRemotePrincipal(principal.principalId).epoch,1);assert.equal((await post({jsonrpc:'2.0',id:1,method:'ping'},h)).status,401);assert.equal(launched,0);
  remoteEpoch=1;assert.equal((await post({jsonrpc:'2.0',id:1,method:'ping'},h)).status,404);
  const fresh=await init();assert.equal((await call('catalog',{schemaVersion:1},fresh)).json.result.structuredContent.data.tools.length,0);
  assert.equal((await call('read_documentation',{schemaVersion:1,tool_id:tool},fresh)).json.result.structuredContent.details.reason,'DENIED');
 }finally{await d.close();}
});
