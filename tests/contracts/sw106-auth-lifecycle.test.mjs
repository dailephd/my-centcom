import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,writeFileSync,readFileSync,realpathSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {DatabaseSync} from 'node:sqlite';
import {createOAuthTokenVerifier} from '../../apps/daemon/dist/projects/oauthTokenVerifier.js';
import {verifyRemoteToken} from '../../apps/daemon/dist/projects/remoteTokenVerifier.js';
import {PairedAuthority} from '../../apps/daemon/dist/projects/pairedAuthority.js';
import * as storage from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {DiagnosticLog} from '../../apps/daemon/dist/storage/diagnosticLog.js';
import {startTunnelLifecycle} from '../../apps/daemon/dist/runtime/tunnelLifecycle.js';
import {InstalledGatewayConfigurationSchema,GatewayResourceMetadataSchema} from '../../packages/contracts/dist/index.js';
const root=realpathSync.native(resolve('.'));
const dir=()=>{const p=join(root,'.switchyard-dev/cache/sw106',randomBytes(8).toString('hex'));mkdirSync(p,{recursive:true});return p;};
const config={issuer:'https://issuer.example.test/realm',resource:'https://resource.example.test/mcp',discoveryUrl:'https://issuer.example.test/realm/.well-known/openid-configuration',introspectionClientId:'centcom-resource',introspectionSecretFile:'keys/oauth-introspection.dpapi'};
const discovery={issuer:config.issuer,authorization_endpoint:config.issuer+'/authorize',token_endpoint:config.issuer+'/token',introspection_endpoint:config.issuer+'/introspect',response_types_supported:['code'],code_challenge_methods_supported:['S256'],introspection_endpoint_auth_methods_supported:['client_secret_basic']};
const claims=()=>({active:true,iss:config.issuer,sub:'user.one',aud:[config.resource],exp:Math.floor(Date.now()/1000)+600,scope:'centcom:catalog centcom:read_documentation',token_type:'Bearer'});
const json=(data)=>new Response(JSON.stringify(data),{headers:{'content-type':'application/json'}});
async function issuer(extra={}){let current=claims(),count=0;const transport=async(url,init)=>{count++;assert.equal(init.redirect,'error');if(url===config.discoveryUrl)return json({...discovery,...extra});assert.equal(url,discovery.introspection_endpoint);assert.ok(init.headers.authorization.startsWith('Basic '));assert.ok(init.body.includes('token='));return json(current);};const auth=await createOAuthTokenVerifier(config,'fixture-introspection-secret',transport);return {...auth,set:value=>current=value,count:()=>count};}

test('OAuth: live introspection verifies exact audience/issuer, expiry, scopes and issuer-side revocation without caching',async()=>{
 const a=await issuer();assert.equal(GatewayResourceMetadataSchema.safeParse(a.metadata).success,true);
 assert.equal((await verifyRemoteToken(a.verifier,'fixture-token',Date.now())).subject,'user.one');
 for(const patch of [{active:false},{iss:'https://other.example.test'},{aud:['wrong']},{aud:[]},{exp:0},{exp:'future'},{nbf:Math.floor(Date.now()/1000)+60},{scope:'unrelated'},{scope:'centcom:catalog',token_type:'id_token'},{sub:''}]){
  a.set({...claims(),...patch});assert.equal(await verifyRemoteToken(a.verifier,'fixture-token',Date.now()),undefined,JSON.stringify(patch));
 }
 a.set({...claims(),scope:'centcom:catalog'});assert.equal(await a.verifier.verify('fixture-token',{issuer:config.issuer,audience:config.resource,now:Date.now(),requiredScopes:['centcom:read_documentation'],signal:new AbortController().signal}),undefined);
 assert.ok(a.count()>10);a.set(claims());assert.ok(await verifyRemoteToken(a.verifier,'fixture-token',Date.now()));a.set({...claims(),active:false});assert.equal(await verifyRemoteToken(a.verifier,'fixture-token',Date.now()),undefined);
});

test('OAuth: invalid discovery, insecure/foreign endpoints, missing PKCE, oversized/malformed responses fail closed',async()=>{
 for(const patch of [{issuer:'https://foreign.example.test'},{introspection_endpoint:'https://foreign.example.test/introspect'},{token_endpoint:'http://issuer.example.test/token'},{code_challenge_methods_supported:[]},{response_types_supported:[]},{introspection_endpoint_auth_methods_supported:[]}])await assert.rejects(()=>issuer(patch));
 await assert.rejects(()=>createOAuthTokenVerifier({...config,issuer:'http://insecure.test'},'fixture',async()=>json(discovery)));
 await assert.rejects(()=>createOAuthTokenVerifier(config,'fixture',async()=>json({padding:'x'.repeat(65536)})));
 await assert.rejects(()=>createOAuthTokenVerifier(config,'fixture',async()=>new Response('bad',{headers:{'content-type':'application/json'}})));
 const a=await createOAuthTokenVerifier(config,'fixture',async url=>url===config.discoveryUrl?json(discovery):new Response('upstream private failure',{status:500}));
 assert.equal(await verifyRemoteToken(a.verifier,'fixture-token',Date.now()),undefined);assert.equal(await verifyRemoteToken(undefined,'fixture-token',Date.now()),undefined);
});

test('closed trusted configuration cannot enable unauthenticated, path-traversing, mixed or implicit tunnel modes',()=>{
 assert.ok(InstalledGatewayConfigurationSchema.safeParse({schemaVersion:1,enabled:false}).success);
 assert.ok(InstalledGatewayConfigurationSchema.safeParse({schemaVersion:1,enabled:true,oauth:config,tunnel:{enabled:false}}).success);
 for(const input of [{schemaVersion:1,enabled:true},{schemaVersion:1,enabled:false,oauth:config},{schemaVersion:1,enabled:true,oauth:{...config,introspectionSecretFile:'../secret'},tunnel:{enabled:false}},{schemaVersion:1,enabled:true,oauth:{...config,resource:'https://resource.test/\n"'},tunnel:{enabled:true,tunnelId:'bad'}}])assert.equal(InstalledGatewayConfigurationSchema.safeParse(input).success,false);
});

test('verified introspection identities bind stably and separately from Chrome; local revoke and exact grants remain authoritative',async()=>{
 const file=join(dir(),'ledger.db');const ledger=new storage.SqliteLedger(file);const authority=new PairedAuthority({ledger,now:Date.now,resolveVerifiedOperationEffect:()=>undefined});
 try{const a=await issuer();const p=await authority.authenticateRemote(a.verifier,'fixture-token');assert.ok(p);assert.equal(ledger.principalIsEnabled(p.principalId),false);assert.equal((await authority.authenticateRemote(a.verifier,'fixture-token')).principalId,p.principalId);
  assert.equal(authority.authorizeRemoteDisclosure(p,'plugin.unapproved','catalog','project.none'),false);
  a.set({...claims(),sub:'user.two'});assert.notEqual((await authority.authenticateRemote(a.verifier,'fixture-token')).principalId,p.principalId);
  a.set(claims());ledger.revokeRemoteEpoch(p.principalId);assert.equal(await authority.authenticateRemote(a.verifier,'fixture-token'),undefined);
 }finally{ledger.close();}
});

test('schema15 migrates populated v14 evidence verbatim, keeps immutable events and tool foreign keys, and records infrastructure without user runs',()=>{
 const file=join(dir(),'migration.db');let raw=new DatabaseSync(file);raw.exec(storage.SCHEMA_V1_SQL);for(let i=2;i<=14;i++)raw.exec(storage[`MIGRATION_V${i}_SQL`]);
 raw.exec('PRAGMA foreign_keys=OFF'); // only seeds a historical fixture header; production migration keeps FKs ON
 raw.exec("INSERT INTO execution_evidence VALUES('run.historical','corr.historical','2026-01-01','driver',NULL,'plugin.fixture','op.read','"+'a'.repeat(64)+"','fingerprint','{}','STARTED',NULL,NULL); INSERT INTO execution_evidence_events VALUES('run.historical',1,'2026-01-01','NOTE',NULL,'historical immutable evidence',0); PRAGMA user_version=14");
 // Supply the referenced historical tool run using the real historical schema; required columns below.
 const columns=raw.prepare('PRAGMA table_info(run_intents)').all();
 const values={run_id:'run.historical',principal_id:'prin.historical',project_id:'project.historical',plugin_id:'plugin.fixture',operation_id:'op.read',request_id:'req.historical',idempotency_key:'idem.historical',request_fingerprint:'a'.repeat(64),prompt_text:'fixture',lifecycle_state:'CREATED',created_at:'2026-01-01',updated_at:'2026-01-01'};
 raw.exec("INSERT INTO projects VALUES('project.historical','fixture','2026-01-01'); INSERT INTO principals(principal_id,exact_origin,token_sha256,token_expires_at,enabled,kind) VALUES('prin.historical','chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','"+'b'.repeat(64)+"','2099-01-01',1,'chrome')");
 for(const col of columns)if(col.notnull&&col.dflt_value===null&&values[col.name]===undefined)values[col.name]=col.type==='INTEGER'?0:'fixture';
 raw.prepare(`INSERT INTO run_intents(${Object.keys(values).join(',')}) VALUES(${Object.values(values).map(()=>'?').join(',')})`).run(...Object.values(values));raw.close();
 const ledger=new storage.SqliteLedger(file);try{
  assert.equal(ledger.getExecutionEvidence('run.historical').events[0].data,'historical immutable evidence');
  const telemetry=new ExecutionTelemetry(ledger);const h=telemetry.begin({subjectKind:'TUNNEL',runId:'service.tunnel.fixture',driver:'tunnel-client',outputProfile:null,pluginId:'infrastructure.tunnel',operationId:'transport',executableSha256:'a'.repeat(64),manifestFingerprint:'a'.repeat(64),config:{},prompt:''});h.stage('TUNNEL_TEST');
  assert.throws(()=>telemetry.begin({runId:'run.missing',driver:'driver',outputProfile:null,pluginId:'plugin.fixture',operationId:'op.read',executableSha256:'a'.repeat(64),manifestFingerprint:'a'.repeat(64),config:{},prompt:''}));
 }finally{ledger.close();}
 raw=new DatabaseSync(file);assert.equal(raw.prepare('PRAGMA user_version').get().user_version,17);assert.equal(raw.prepare('PRAGMA foreign_key_check').all().length,0);assert.equal(raw.prepare('SELECT count(*) n FROM run_intents').get().n,1);assert.throws(()=>raw.exec("UPDATE execution_evidence_events SET data='tamper'"),/APPEND_ONLY/);raw.close();
});

test('tunnel lifecycle refuses browser port and missing configuration before any process launch',async()=>{
 const input={projectRoot:root,dataRoot:dir(),gatewayPort:1234,browserPort:1234,tunnelId:'tunnel_'+'1'.repeat(32),diag:new DiagnosticLog(),telemetry:{assertWritable(){throw Error('no audit')}}};
 await assert.rejects(()=>startTunnelLifecycle(input),/CONFIGURATION_INVALID/);
 await assert.rejects(()=>startTunnelLifecycle({...input,gatewayPort:2345,tunnelId:'invalid'}),/CONFIGURATION_INVALID/);
});

test('tunnel uses pinned supervised child, environment credential, prior durable evidence, bounded redacted output and owned stop',async()=>{
 const data=dir(),ledger=new storage.SqliteLedger(join(data,'ledger.db'));const diag=new DiagnosticLog({dir:join(data,'logs')});const telemetry=new ExecutionTelemetry(ledger);let launched=0,spec,child;
 const supervisor={verifyHelper:async()=>{},checkLaunchRequest(){},spawn(value){launched++;spec=value;child=new EventEmitter();child.stdout=new PassThrough();child.stderr=new PassThrough();child.helperPid=123;child.kill=()=>{queueMicrotask(()=>child.emit('close',0));return true;};queueMicrotask(()=>child.emit('spawn'));return child;}};
 try{const h=await startTunnelLifecycle({projectRoot:root,dataRoot:data,gatewayPort:2345,browserPort:1234,tunnelId:'tunnel_'+'1'.repeat(32),diag,telemetry},{supervisor,credential:()=> 'fixture-secret'});
  assert.equal(launched,1);assert.equal(spec.env.CONTROL_PLANE_API_KEY,'fixture-secret');assert.ok(!JSON.stringify(spec.args).includes('fixture-secret'));const profile=JSON.parse(readFileSync(spec.args[2],'utf8'));assert.equal(profile.mcp.server_urls[0].url,'http://127.0.0.1:2345/mcp');assert.equal(profile.control_plane.api_key,'env:CONTROL_PLANE_API_KEY');
  assert.equal(profile.harpoon.allow_plaintext_http,true);assert.equal(profile.harpoon.targets,undefined);assert.equal(profile.mcp.server_urls.length,1);
  child.stdout.write('fixture-secret never persist this raw line\n');await h.close();assert.equal(h.snapshot().state,'STOPPED');assert.equal(h.snapshot().delivery,'NOT_VERIFIED');
  const record=JSON.parse(readFileSync(join(data,'run/tunnel-runtime.json'),'utf8'));const e=ledger.getExecutionEvidence(`service.tunnel.${record.generation}.1`);assert.ok(e);assert.ok(!JSON.stringify(e).includes('fixture-secret'));assert.ok(e.events.some(v=>v.stage==='TUNNEL_PROCESS_STARTED'));
  const previousProfile=spec.args[2];const next=await startTunnelLifecycle({projectRoot:root,dataRoot:data,gatewayPort:3456,browserPort:1234,tunnelId:'tunnel_'+'1'.repeat(32),diag,telemetry},{supervisor,credential:()=> 'fixture-secret'});
  assert.equal(JSON.parse(readFileSync(spec.args[2],'utf8')).mcp.server_urls[0].url,'http://127.0.0.1:3456/mcp');assert.notEqual(spec.args[2],previousProfile);await next.close();
 }finally{ledger.close();}
});

test('tunnel restarts a failed owned child with fresh health evidence; audit failure prevents launch',async()=>{
 const data=dir(),ledger=new storage.SqliteLedger(join(data,'ledger.db'));const diag=new DiagnosticLog({dir:join(data,'logs')});const telemetry=new ExecutionTelemetry(ledger);let launched=0;const specs=[],children=[];
 const supervisor={verifyHelper:async()=>{},checkLaunchRequest(){},spawn(spec){launched++;specs.push(spec);const child=new EventEmitter();child.stdout=new PassThrough();child.stderr=new PassThrough();child.kill=()=>{queueMicrotask(()=>child.emit('close',0));return true;};children.push(child);queueMicrotask(()=>child.emit('spawn'));return child;}};
 const input={projectRoot:root,dataRoot:data,gatewayPort:2345,browserPort:1234,tunnelId:'tunnel_'+'1'.repeat(32),diag,telemetry};
 try{
  await assert.rejects(()=>startTunnelLifecycle({...input,telemetry:{assertWritable(){throw new Error('TELEMETRY_UNAVAILABLE');}}},{supervisor,credential:()=> 'fixture-secret'}));assert.equal(launched,0);
  const h=await startTunnelLifecycle(input,{supervisor,credential:()=> 'fixture-secret'});const firstHealth=JSON.parse(readFileSync(specs[0].args[2],'utf8')).health.url_file;
  await new Promise(r=>setImmediate(r));children[0].emit('close',1);
  for(let i=0;i<65&&launched<2;i++)await new Promise(r=>setTimeout(r,100));
  assert.equal(launched,2);assert.notEqual(firstHealth,JSON.parse(readFileSync(specs[1].args[2],'utf8')).health.url_file);
  await h.close();assert.equal(h.snapshot().state,'STOPPED');
 }finally{ledger.close();}
});
