import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,writeFileSync,readFileSync,realpathSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {createVerifiedCapabilityRegistry} from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import {startSecureDaemon} from '../../apps/daemon/dist/bootstrap/secureMain.js';
import {assertOrInitializePrivateDataRoot} from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';
import {loadInstalledGateway} from '../../apps/daemon/dist/bootstrap/gatewayConfiguration.js';
import {SqliteLedger} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {GatewayDisclosureReviewSchema,InstalledGatewayConfigurationSchema} from '../../packages/contracts/dist/index.js';
import {startTunnelLifecycle} from '../../apps/daemon/dist/runtime/tunnelLifecycle.js';
import {DiagnosticLog} from '../../apps/daemon/dist/storage/diagnosticLog.js';
const root=realpathSync.native(resolve('.')),sha=s=>createHash('sha256').update(s).digest('hex');
const oauth={issuer:'https://issuer.example.test',resource:'https://resource.example.test/mcp',discoveryUrl:'https://issuer.example.test/.well-known/openid-configuration',introspectionClientId:'fixture-client',introspectionSecretFile:'keys/oauth-introspection.dpapi'};
const discovery={issuer:oauth.issuer,authorization_endpoint:oauth.issuer+'/authorize',token_endpoint:oauth.issuer+'/token',introspection_endpoint:oauth.issuer+'/introspect',response_types_supported:['code'],code_challenge_methods_supported:['S256'],introspection_endpoint_auth_methods_supported:['client_secret_basic']};
test('installed default supervisor accepts the verified build receipt then refuses empty credentials before launch',{skip:process.platform!=='win32'},async()=>{
 await assert.rejects(()=>startTunnelLifecycle({projectRoot:root,dataRoot:join(root,'.switchyard-dev/cache/sw109'),gatewayPort:12345,browserPort:12346,tunnelId:'tunnel_'+'1'.repeat(32),diag:new DiagnosticLog(),telemetry:{assertWritable(){throw Error('NO_LAUNCH_PERMITTED');}}},{credential:()=>''}),/TUNNEL_CREDENTIAL_INVALID/);
});
async function fixture(){
 const data=join(root,'.switchyard-data','sw109-'+randomBytes(6).toString('hex'));assertOrInitializePrivateDataRoot({projectRoot:root,dataRoot:data});mkdirSync(join(data,'keys'));
 const sealed=execFileSync(join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoProfile','-NonInteractive','-Command',"$s=ConvertTo-SecureString ([Console]::In.ReadToEnd()) -AsPlainText -Force;try{ConvertFrom-SecureString $s}finally{$s.Dispose()}"],{input:'SW109_TEST_ONLY',windowsHide:true,stdio:['pipe','pipe','ignore']});writeFileSync(join(data,'keys/oauth-introspection.dpapi'),sealed);
 writeFileSync(join(data,'fixture.exe'),'INERT; NEVER EXECUTE');
 const manifest={schemaVersion:1,id:'plugin.sw109',kind:'command',name:'Fixture',version:'1.0.0',description:'harmless',state:'registered',operations:{'op.read':{id:'op.read',name:'Read',description:'Unavailable',effectClass:'read',inputSchema:{type:'object',additionalProperties:false},executablePolicy:{executable:'fixture.exe',args:[],allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},timeoutMs:1000,outputBounds:{maxOutputBytes:1024},projectCwdRequired:true}}};
 const registry=createVerifiedCapabilityRegistry(),record=await registry.register({manifestJson:JSON.stringify(manifest),executablePath:join(data,'fixture.exe')});
 const text='SW109 approved static fixture; no repository content.';
 const review={toolId:manifest.id,manifestFingerprint:record.manifestFingerprint,installedVersion:'1.0.0',displayName:'Reviewed fixture',documentation:[{section:'overview',text,sha256:sha(text),sourceVersion:'1.0.0'}]};
 const approval={schemaVersion:1,registrations:[{executableFile:'fixture.exe',manifestJson:JSON.stringify(manifest),review}]};
 const config={schemaVersion:1,enabled:true,oauth,reviewedDisclosureFile:'gateway-disclosure.json',tunnel:{enabled:false}};
 writeFileSync(join(data,'gateway-disclosure.json'),JSON.stringify(approval));writeFileSync(join(data,'gateway.json'),JSON.stringify(config));return {data,approval,config,text};
}
test('strict trusted review configuration never accepts traversal, unknown fields or implicit disclosure',()=>{
 assert.equal(InstalledGatewayConfigurationSchema.safeParse({schemaVersion:1,enabled:true,oauth,tunnel:{enabled:false}}).success,true);
 for(const value of ['../review.json','keys/secret.dpapi','other.json'])assert.equal(InstalledGatewayConfigurationSchema.safeParse({schemaVersion:1,enabled:true,oauth,tunnel:{enabled:false},reviewedDisclosureFile:value}).success,false);
 assert.equal(GatewayDisclosureReviewSchema.safeParse({schemaVersion:1,registrations:[],enable:true}).success,false);
});
test('normal installed composition projects pinned review but discloses nothing without exact remote grants; revoke persists',{skip:process.platform!=='win32'},async()=>{
 const f=await fixture(),nativeFetch=globalThis.fetch;let daemon;
 globalThis.fetch=async(url,init)=>String(url).startsWith(oauth.issuer)?new Response(JSON.stringify(url===oauth.discoveryUrl?discovery:{active:true,iss:oauth.issuer,aud:[oauth.resource],sub:'fixture-user',scope:'centcom:catalog centcom:read_documentation',exp:Math.floor(Date.now()/1000)+300,token_type:'Bearer'}),{headers:{'content-type':'application/json'}}):nativeFetch(url,init);
 try{
  daemon=await startSecureDaemon({projectRoot:root,dataRoot:f.data});assert.ok(daemon.gateway);assert.notEqual(daemon.gateway.port,daemon.port);
  const app=daemon.gateway.app,headers={authorization:'Bearer TEST_ONLY',accept:'application/json, text/event-stream','content-type':'application/json'};let id=0;
  const post=body=>app.inject({method:'POST',url:'/mcp',headers,payload:body});
  let r=await post({jsonrpc:'2.0',id:++id,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'test',version:'1'}}});assert.equal(r.statusCode,200);
  headers['mcp-session-id']=r.headers['mcp-session-id'];headers['mcp-protocol-version']='2025-11-25';await post({jsonrpc:'2.0',method:'notifications/initialized'});
  const call=(name,args)=>post({jsonrpc:'2.0',id:++id,method:'tools/call',params:{name,arguments:args}});
  r=await call('catalog',{schemaVersion:1});assert.ok(!r.body.includes('plugin.sw109'));
  const principals=daemon.ledger.remotePrincipalsForIssuer(oauth.issuer);assert.equal(principals.length,1);assert.deepEqual(Object.keys(principals[0]).sort(),['enabled','epoch','principalId']);assert.equal(daemon.ledger.remotePrincipalsForIssuer('https://other.example.test').length,0);
  daemon.authority.registerApprovedProject('project.sw109',root);const grants=['catalog','read_documentation'].map(scope=>daemon.authority.grantRemoteDisclosure(principals[0].principalId,'project.sw109','plugin.sw109',scope,new Date(Date.now()+60000)));
  r=await call('catalog',{schemaVersion:1});assert.ok(r.body.includes('plugin.sw109'));assert.ok(!r.body.includes(f.data));
  r=await call('read_documentation',{schemaVersion:1,tool_id:'plugin.sw109'});assert.equal(r.json().result.structuredContent.data.text,f.text);
  for(const grant of grants)daemon.ledger.revokeGrant(grant);
  r=await call('read_documentation',{schemaVersion:1,tool_id:'plugin.sw109'});assert.equal(r.json().result.isError,true);assert.ok(!r.body.includes(f.text));
  await daemon.close();daemon=undefined;const ledger=new SqliteLedger(join(f.data,'secure-ledger.db'));try{assert.equal(ledger.remoteDisclosureGrants(principals[0].principalId,'plugin.sw109','catalog',0,new Date().toISOString()).length,0);}finally{ledger.close();}
  for(const patch of [a=>a.registrations[0].review.documentation[0].text='tampered',a=>a.registrations[0].review.installedVersion='2.0.0',a=>a.registrations[0].review.manifestFingerprint='0'.repeat(64),a=>a.registrations[0].executableFile='../fixture.exe']){
   const bad=structuredClone(f.approval);patch(bad);writeFileSync(join(f.data,'gateway-disclosure.json'),JSON.stringify(bad));await assert.rejects(()=>loadInstalledGateway(f.data),/CONFIGURATION_INVALID/);
  }
 }finally{if(daemon)await daemon.close();globalThis.fetch=nativeFetch;}
});
