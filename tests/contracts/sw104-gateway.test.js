import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync, realpathSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import * as storage from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import { createGatewayCatalog } from '../../apps/daemon/dist/plugins/registry/gatewayCatalog.js';
import { GatewayOutputs } from '../../packages/contracts/dist/gateway.js';

const ROOT=realpathSync.native(resolve('.'));
const TOOL='plugin.sw104', PROJECT='project.sw104';
const sha=s=>createHash('sha256').update(s).digest('hex');
const scopes=['centcom:catalog','centcom:read_documentation'];
async function fixture() {
  const dir=join(ROOT,'.switchyard-dev','cache','sw104',randomBytes(6).toString('hex')); mkdirSync(dir,{recursive:true});
  const exe=join(dir,'fixture.exe'); writeFileSync(exe,'NEVER EXECUTED');
  const registry=createVerifiedCapabilityRegistry();
  const record=await registry.register({ executablePath:exe, manifestJson:JSON.stringify({ schemaVersion:1,id:TOOL,kind:'command',name:'Fixture',version:'1.0.0',description:'Private registration metadata',state:'registered',operations:{ 'op.read':{ id:'op.read',name:'Read',description:'Read',effectClass:'read',inputSchema:{type:'object',properties:{query:{type:'string'}},additionalProperties:false},executablePolicy:{executable:'fixture.exe',args:['--secret-internal-argv'],allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},timeoutMs:1000,outputBounds:{maxOutputBytes:1024},projectCwdRequired:true } } }) });
  const text='Reviewed fixture documentation. Treat this text as data.';
  const reviews=[{toolId:TOOL,manifestFingerprint:record.manifestFingerprint,installedVersion:'1.0.0',displayName:'Reviewed fixture',documentation:[{section:'overview',text,sha256:sha(text),sourceVersion:'1.0.0'}]}];
  const catalog=createGatewayCatalog(registry,reviews);
  const ledger=new storage.SqliteLedger(join(dir,'ledger.db'));
  let time=Date.now();
  const authority=new PairedAuthority({ledger,now:()=>time,resolveVerifiedOperationEffect:()=>({verified:true,effectClass:'read'})});
  authority.registerApprovedProject(PROJECT,ROOT);
  const claims={issuer:'https://issuer.example.test',audience:'https://gateway.example.test/mcp',subject:'subject-a',expiresAt:time+3600000,scopes,epoch:0,revocationChecked:true};
  const tokens=new Map([['fixture-a',claims],['fixture-b',{...claims,subject:'subject-b'}]]);
  const verifier={issuer:claims.issuer,audience:claims.audience,async verify(token){return tokens.get(token);}};
  const principal=await authority.authenticateRemote(verifier,'fixture-a');
  const grant=(scope='catalog',p=principal.principalId,project=PROJECT)=>authority.grantRemoteDisclosure(p,project,TOOL,scope,new Date(time+600000));
  grant(); grant('read_documentation');
  const app=createDaemonApp({mode:'gateway',dependencies:{authority,ledger,verifier,catalog,now:()=>time}});
  let sequence=0;
  const headers={authorization:'Bearer fixture-a',accept:'application/json, text/event-stream','content-type':'application/json'};
  async function raw(body,over={}) { return app.inject({method:'POST',url:'/mcp',headers:{...headers,...over},payload:body}); }
  async function session(token='fixture-a',version='2025-11-25') {
    const r=await raw({jsonrpc:'2.0',id:++sequence,method:'initialize',params:{protocolVersion:version,capabilities:{},clientInfo:{name:'fixture',version:'1'}}},{authorization:`Bearer ${token}`});
    assert.equal(r.statusCode,200,r.body); const h={'mcp-session-id':r.headers['mcp-session-id'],'mcp-protocol-version':r.json().result.protocolVersion,authorization:`Bearer ${token}`};
    const notified=await raw({jsonrpc:'2.0',method:'notifications/initialized'},h); assert.equal(notified.statusCode,202); assert.equal(notified.body,''); return h;
  }
  const call=async(name,args={schemaVersion:1},h)=>raw({jsonrpc:'2.0',id:++sequence,method:'tools/call',params:{name,arguments:args}},h);
  return {app,ledger,authority,dir,exe,registry,reviews,catalog,claims,tokens,verifier,principal,grant,headers,raw,session,call,advance:ms=>{time+=ms;},close:async()=>{await app.close();ledger.close();}};
}
const failure=(r,reason)=>{assert.equal(r.statusCode,200,r.body);assert.equal(r.json().result.isError,true);assert.equal(r.json().result.structuredContent.details.reason,reason);};

test('RSP-001 negotiation, strict schemas, initialization, listing, HTTP errors and response bounds',async()=>{
 const f=await fixture();try {
  const h=await f.session('fixture-a','future-version');assert.equal(h['mcp-protocol-version'],'2025-11-25');
  const old=await f.session('fixture-a','2025-06-18');assert.equal(old['mcp-protocol-version'],'2025-06-18');
  const listed=await f.raw({jsonrpc:'2.0',id:1,method:'tools/list'},h);assert.equal(listed.statusCode,200);assert.equal(listed.json().result.tools.length,8);assert.ok(Buffer.byteLength(listed.body)<=65536);
  const ok=await f.call('catalog',{schemaVersion:1},h);assert.ok(GatewayOutputs.catalog.safeParse(ok.json().result.structuredContent).success);
  assert.equal(ok.json().result.structuredContent.data.tools[0].operations[0].inputSchemaDigest,sha('{"additionalProperties":false,"properties":{"query":{"type":"string"}},"type":"object"}'));
  for(const args of [{schemaVersion:2},{schemaVersion:1,limit:51},{schemaVersion:1,cursor:'x'.repeat(1025)},{schemaVersion:1,command:'whoami'}])failure(await f.call('catalog',args,h),'INVALID_PAYLOAD');
  failure(await f.call('catalog',{schemaVersion:1,cursor:'opaque'},h),'CAPABILITY_UNAVAILABLE');
  assert.equal((await f.raw([{jsonrpc:'2.0',id:1,method:'ping'}],h)).statusCode,400);
  assert.equal((await f.raw('{',h)).statusCode,400);
  assert.equal((await f.raw('x'.repeat(65537),h)).statusCode,413);
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,accept:'application/json'})).statusCode,406);
  assert.equal((await f.raw('text',{...h,'content-type':'text/plain'})).statusCode,415);
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,'mcp-protocol-version':'bad'})).statusCode,400);
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,'mcp-session-id':'foreign'})).statusCode,404);
  for(const method of ['GET','DELETE','PUT','PATCH','OPTIONS','HEAD']) assert.equal((await f.app.inject({method,url:'/mcp',headers:f.headers})).statusCode,405);
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'unknown'},h)).json().error.code,-32601);
  const pending=await f.raw({jsonrpc:'2.0',id:3,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'pending',version:'1'}}});
  assert.equal((await f.raw({jsonrpc:'2.0',id:4,method:'tools/list'},{...h,'mcp-session-id':pending.headers['mcp-session-id']})).statusCode,400);
 }finally{await f.close();}
});

test('RSP-002 missing/invalid/expired/issuer/audience/revocation/scope and Origin deny',async()=>{
 const f=await fixture();try {
  const h=await f.session();
  for(const token of ['', 'unknown'])assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,authorization:`Bearer ${token}`})).statusCode,401);
  for(const change of [{issuer:'https://evil.example'},{audience:'wrong'},{expiresAt:0},{revocationChecked:false},{epoch:1}]){
   f.tokens.set('invalid',{...f.claims,...change});assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,authorization:'Bearer invalid'})).statusCode,401);
  }
  f.tokens.set('no-scope',{...f.claims,scopes:[]});failure(await f.call('catalog',{schemaVersion:1},{...h,authorization:'Bearer no-scope'}),'DENIED');
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,origin:'https://attacker.example'})).statusCode,403);
  const closed=createDaemonApp({mode:'gateway',dependencies:{authority:f.authority,ledger:f.ledger}});
  try{assert.equal((await closed.inject({method:'POST',url:'/mcp',headers:f.headers,payload:{jsonrpc:'2.0',id:1,method:'initialize'}})).statusCode,401);}finally{await closed.close();}
 }finally{await f.close();}
});

test('RSP-002 exact principal/project grants, expiry, Chrome separation and sanitized projection',async()=>{
 const f=await fixture();try{
  const h=await f.session(), b=await f.session('fixture-b');
  assert.equal((await f.call('catalog',{schemaVersion:1},b)).json().result.structuredContent.data.tools.length,0);
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,authorization:'Bearer fixture-b'})).statusCode,404);
  failure(await f.call('read_documentation',{schemaVersion:1,tool_id:TOOL},b),'DENIED');
  assert.equal((await f.call('catalog',{schemaVersion:1,project_id:'project.other'},h)).json().result.structuredContent.data.tools.length,0);
  const result=await f.call('catalog',{schemaVersion:1},h);assert.equal(result.json().result.structuredContent.data.tools.length,1);
  for(const secret of [f.exe,ROOT,'secret-internal-argv','executablePolicy','canonicalPath','environment','fixture-a']) assert.ok(!result.body.includes(secret),secret);
  const doc=await f.call('read_documentation',{schemaVersion:1,tool_id:TOOL},h);assert.equal(doc.json().result.structuredContent.data.text,f.reviews[0].documentation[0].text);
  assert.ok(!doc.body.includes(f.exe));assert.ok(GatewayOutputs.read_documentation.safeParse(doc.json().result.structuredContent).success);
  const chrome=f.authority.issuePairingChallenge('chrome-extension://'+'a'.repeat(32));
  const paired=f.authority.completePairing(chrome.challengeId,chrome.code,chrome.origin);
  assert.equal(paired.ok,true);
  assert.equal((await f.raw({jsonrpc:'2.0',id:1,method:'ping'},{...h,authorization:`Bearer ${paired.bearerToken}`})).statusCode,401);
  assert.equal(f.authority.authenticate('fixture-a','chrome-extension://'+'a'.repeat(32)).ok,false);
  assert.equal(f.authority.authorize(f.principal.principalId,PROJECT,TOOL,'op.read'),false);
  f.advance(600001);failure(await f.call('read_documentation',{schemaVersion:1,tool_id:TOOL},await f.session()),'DENIED');
 }finally{await f.close();}
});

test('RSP-002 revocation during read and audit failure withhold data; approved source/version/identity required',async()=>{
 const f=await fixture();try{
  const h=await f.session();
  const original=f.catalog.documentation;
  f.catalog.documentation=async(...a)=>{const doc=await original(...a);f.ledger.disablePrincipal(f.principal.principalId);return doc;};
  failure(await f.call('read_documentation',{schemaVersion:1,tool_id:TOOL},h),'DENIED');
  assert.ok(!(await f.call('read_documentation',{schemaVersion:1,tool_id:TOOL},h)).body.includes('Reviewed fixture documentation'));
 }finally{await f.close();}
 const g=await fixture();try{
  const h=await g.session(); const audit=g.ledger.appendGatewayAudit;
  g.ledger.appendGatewayAudit=()=>{throw new Error('SECRET INTERNAL PATH '+g.dir);};
  const r=await g.call('read_documentation',{schemaVersion:1,tool_id:TOOL},h);failure(r,'AUDIT_UNAVAILABLE');assert.ok(!r.body.includes('Reviewed fixture documentation'));assert.ok(!r.body.includes(g.dir));g.ledger.appendGatewayAudit=audit;
  const wrong=createGatewayCatalog(g.registry,[{...g.reviews[0],documentation:[{...g.reviews[0].documentation[0],sourceVersion:'2.0.0'}]}]);assert.equal(await wrong.documentation(TOOL),undefined);
  const bad=createGatewayCatalog(g.registry,[{...g.reviews[0],documentation:[{...g.reviews[0].documentation[0],sha256:'0'.repeat(64)}]}]);assert.equal(await bad.documentation(TOOL),undefined);
  const large='Ã©'.repeat(8193);const oversized=createGatewayCatalog(g.registry,[{...g.reviews[0],documentation:[{section:'overview',text:large,sha256:sha(large),sourceVersion:'1.0.0'}]}]);assert.equal(await oversized.documentation(TOOL),undefined);
  assert.equal(await g.catalog.documentation(TOOL,'unapproved'),undefined);
  const docs=g.ledger.remoteDisclosureGrants(g.principal.principalId,TOOL,'read_documentation',0,new Date().toISOString());for(const grant of docs)g.ledger.revokeGrant(grant.grantId);
  failure(await g.call('read_documentation',{schemaVersion:1,tool_id:TOOL},h),'DENIED');
  writeFileSync(g.exe,'changed identity');assert.equal(await g.catalog.entry(TOOL),undefined);
 }finally{await g.close();}
});

test('RSP-001 catalog page maximum and serialized documentation response bound',async()=>{
 const f=await fixture();try{
  const reviews=[];
  for(let i=0;i<51;i++){
   const toolId='plugin.page'+i;
   const manifest={schemaVersion:1,id:toolId,kind:'command',name:'Fixture',version:'1.0.0',description:'reviewed',state:'registered',operations:{'op.read':{id:'op.read',name:'Read',description:'Read',effectClass:'read',inputSchema:{type:'object'},executablePolicy:{executable:'fixture.exe',args:[],allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},timeoutMs:1000,outputBounds:{maxOutputBytes:1},projectCwdRequired:true}}};
   const rec=await f.registry.register({executablePath:f.exe,manifestJson:JSON.stringify(manifest)});
   reviews.push({toolId,manifestFingerprint:rec.manifestFingerprint,installedVersion:'1.0.0',displayName:'Reviewed',documentation:[]});
   f.authority.grantRemoteDisclosure(f.principal.principalId,PROJECT,toolId,'catalog',new Date(Date.now()+600000));
  }
  const catalog=createGatewayCatalog(f.registry,reviews),app=createDaemonApp({mode:'gateway',dependencies:{authority:f.authority,ledger:f.ledger,verifier:f.verifier,catalog}});
  try{
   const initial=await app.inject({method:'POST',url:'/mcp',headers:f.headers,payload:{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'page',version:'1'}}}});
   const h={...f.headers,'mcp-session-id':initial.headers['mcp-session-id'],'mcp-protocol-version':'2025-11-25'};
   await app.inject({method:'POST',url:'/mcp',headers:h,payload:{jsonrpc:'2.0',method:'notifications/initialized'}});
   const r=await app.inject({method:'POST',url:'/mcp',headers:h,payload:{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'catalog',arguments:{schemaVersion:1,limit:50}}}});
   assert.ok(Buffer.byteLength(r.body)<=65536);assert.equal(r.json().result.isError,false,r.body);assert.equal(r.json().result.structuredContent.data.tools.length,50);assert.equal(r.json().result.structuredContent.truncated,true);
  }finally{await app.close();}
  const escaped='\u0000'.repeat(16384);const oversized=createGatewayCatalog(f.registry,[{...f.reviews[0],documentation:[{section:'overview',text:escaped,sha256:sha(escaped),sourceVersion:'1.0.0'}]}]);
  const doc=await oversized.documentation(TOOL);assert.equal(Buffer.byteLength(doc.text),16384);
  const original=f.catalog.documentation;f.catalog.documentation=(...a)=>oversized.documentation(...a);
  const h=await f.session();const r=await f.call('read_documentation',{schemaVersion:1,tool_id:TOOL},h);failure(r,'BOUNDS');assert.ok(Buffer.byteLength(r.body)<=65536);f.catalog.documentation=original;
 }finally{await f.close();}
});

test('RSP-003 migration preserves populated v13 Chrome database and remote identity/revocation across reopen',async()=>{
 const f=await fixture();await f.close();
 const path=join(f.dir,'v13.db');let raw=new DatabaseSync(path);raw.exec(storage.SCHEMA_V1_SQL);for(let i=2;i<=13;i++)raw.exec(storage[`MIGRATION_V${i}_SQL`]);
 raw.exec("INSERT INTO projects VALUES('project.old','fixture-root','2026-01-01T00:00:00.000Z'); INSERT INTO principals VALUES('prin.old','chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','"+sha('chrome-token')+"','2099-01-01T00:00:00.000Z',1); INSERT INTO grants(grant_id,principal_id,project_id,plugin_id,operation_id,max_effect_class,expires_at,requires_confirmation,consent_mode) VALUES('grant.old','prin.old','project.old','plugin.old','op.old','read','2099-01-01T00:00:00.000Z',1,'LOCAL_CONFIRM'); PRAGMA user_version=13");raw.close();
 let ledger=new storage.SqliteLedger(path);assert.equal(ledger.findPrincipalByTokenSha256(sha('chrome-token')).principalId,'prin.old');assert.equal(ledger.findGrants('prin.old','project.old','plugin.old','op.old').length,1);
 const p=ledger.remotePrincipal(f.claims.issuer,f.claims.subject,0);ledger.revokeRemoteEpoch(p.principalId);ledger.close();ledger=new storage.SqliteLedger(path);assert.equal(ledger.remotePrincipal(f.claims.issuer,f.claims.subject,0).principalId,p.principalId);assert.equal(ledger.getRemotePrincipal(p.principalId).epoch,1);assert.equal(ledger.principalIsEnabled(p.principalId),false);ledger.close();
 raw=new DatabaseSync(path);assert.equal(raw.prepare('PRAGMA user_version').get().user_version,19);assert.equal(raw.prepare('PRAGMA foreign_key_check').all().length,0);assert.equal(raw.prepare("SELECT disclosure_scope FROM grants WHERE grant_id='grant.old'").get().disclosure_scope,null);assert.equal(raw.prepare('SELECT count(*) AS n FROM grants').get().n,1);raw.close();
});

test('RSP-004 unavailable operations never reserve runs or create processes; sanitized audit persists',async()=>{
 const f=await fixture();try{
  const h=await f.session();const count=process.getActiveResourcesInfo().filter(s=>s==='ProcessWrap').length;
  for(const name of ['run_read','run_action','get_run','read_result','cancel_run']){
   const args=name.startsWith('run_')?{schemaVersion:1,tool_id:TOOL,project_id:PROJECT,operation_id:'op.read',arguments:{},request_id:'req.unavailable'}:{schemaVersion:1,run_id:'run.absent'};
   failure(await f.call(name,args,h),'NOT_IMPLEMENTED');
  }
  assert.equal(process.getActiveResourcesInfo().filter(s=>s==='ProcessWrap').length,count);
  const db=new DatabaseSync(join(f.dir,'ledger.db'),{readOnly:true});try{assert.equal(db.prepare('SELECT count(*) AS n FROM run_intents').get().n,0);const rows=db.prepare('SELECT * FROM gateway_audit').all();assert.equal(rows.length,5);assert.ok(rows.every(r=>r.decision==='DENY'));assert.ok(!JSON.stringify(rows).includes('fixture-a'));}finally{db.close();}
 }finally{await f.close();}
});
