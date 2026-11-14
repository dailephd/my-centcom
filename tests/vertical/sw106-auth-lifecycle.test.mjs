import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,writeFileSync,readFileSync,existsSync,realpathSync,linkSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import {execFileSync,spawn} from 'node:child_process';
import {startSecureDaemon} from '../../apps/daemon/dist/bootstrap/secureMain.js';
import {assertOrInitializePrivateDataRoot} from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';
import {loadInstalledGateway,readPrivateGatewayFile} from '../../apps/daemon/dist/bootstrap/gatewayConfiguration.js';
import {unprotectPowerShellSecret} from '../../apps/daemon/dist/storage/protectedSecrets.js';
const win=process.platform==='win32',root=realpathSync.native(resolve('.'));
const data=()=>{const d=join(root,'.switchyard-data','sw106-'+randomBytes(8).toString('hex'));assertOrInitializePrivateDataRoot({projectRoot:root,dataRoot:d});return d;};
const config={schemaVersion:1,enabled:true,oauth:{issuer:'https://issuer.example.test/realm',resource:'https://resource.example.test/mcp',discoveryUrl:'https://issuer.example.test/realm/.well-known/openid-configuration',introspectionClientId:'resource',introspectionSecretFile:'keys/oauth-introspection.dpapi'},tunnel:{enabled:false}};
const discovery={issuer:config.oauth.issuer,authorization_endpoint:config.oauth.issuer+'/auth',token_endpoint:config.oauth.issuer+'/token',introspection_endpoint:config.oauth.issuer+'/introspect',response_types_supported:['code'],code_challenge_methods_supported:['S256'],introspection_endpoint_auth_methods_supported:['client_secret_basic']};
function seal(secret){return execFileSync(join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoProfile','-NonInteractive','-Command',"$ErrorActionPreference='Stop'; $s=ConvertTo-SecureString ([Console]::In.ReadToEnd()) -AsPlainText -Force; try {ConvertFrom-SecureString $s} finally {$s.Dispose()}"],{input:secret,windowsHide:true,stdio:['pipe','pipe','ignore'],timeout:10000});}
test('protected production configuration: absent/disabled do not enable ingress; malformed config/credential/path fail closed',{skip:!win},async()=>{
 const d=data();assert.equal(await loadInstalledGateway(d),undefined);
 writeFileSync(join(d,'gateway.json'),JSON.stringify({schemaVersion:1,enabled:false}));assert.equal(await loadInstalledGateway(d),undefined);
 writeFileSync(join(d,'gateway.json'),'{}');await assert.rejects(()=>loadInstalledGateway(d),/CONFIGURATION_INVALID/);
 writeFileSync(join(d,'gateway.json'),JSON.stringify(config));await assert.rejects(()=>loadInstalledGateway(d));
 assert.throws(()=>readPrivateGatewayFile(d,'../outside'));assert.throws(()=>unprotectPowerShellSecret(Buffer.from('invalid-ciphertext')),/DPAPI_FAILED/);
 mkdirSync(join(d,'keys'));const sealed=seal('fixture-secret');writeFileSync(join(d,'keys/fixture.dpapi'),sealed);
 assert.equal(unprotectPowerShellSecret(readPrivateGatewayFile(d,'keys/fixture.dpapi')),'fixture-secret');
 writeFileSync(join(d,'keys/oversize.dpapi'),Buffer.alloc(32769));assert.throws(()=>readPrivateGatewayFile(d,'keys/oversize.dpapi'));
 linkSync(join(d,'keys/fixture.dpapi'),join(d,'keys/alias.dpapi'));assert.throws(()=>readPrivateGatewayFile(d,'keys/alias.dpapi'));
 writeFileSync(join(d,'keys/broad.dpapi'),sealed);execFileSync(join(process.env.SystemRoot,'System32/icacls.exe'),[join(d,'keys/broad.dpapi'),'/grant','*S-1-5-32-545:(R)'],{windowsHide:true,stdio:'ignore'});assert.throws(()=>readPrivateGatewayFile(d,'keys/broad.dpapi'));
});

test('installed secure composition loads verified OAuth config, isolates listeners and publishes metadata/challenges without project disclosure',{skip:!win},async()=>{
 const d=data();mkdirSync(join(d,'keys'));writeFileSync(join(d,config.oauth.introspectionSecretFile),seal('fixture-secret'));writeFileSync(join(d,'gateway.json'),JSON.stringify(config));
 const nativeFetch=globalThis.fetch;let active=true;let daemon;
 globalThis.fetch=async(url,init)=>String(url).startsWith(config.oauth.issuer)?new Response(JSON.stringify(String(url)===config.oauth.discoveryUrl?discovery:{active,iss:config.oauth.issuer,sub:'user.fixture',aud:config.oauth.resource,exp:Math.floor(Date.now()/1000)+600,scope:'centcom:catalog centcom:read_documentation',token_type:'Bearer'}),{headers:{'content-type':'application/json'}}):nativeFetch(url,init);
 try{
  daemon=await startSecureDaemon({projectRoot:root,dataRoot:d});assert.ok(daemon.gateway);assert.notEqual(daemon.port,daemon.gateway.port);assert.equal(daemon.gateway.app.server.address().address,'127.0.0.1');
  const runtime=JSON.parse(readFileSync(join(d,'run/daemon.json'),'utf8'));assert.equal(runtime.gatewayPort,daemon.gateway.port);assert.equal(runtime.tunnelConfigured,false);
  const metaPath='/.well-known/oauth-protected-resource/mcp';let r=await nativeFetch(daemon.gateway.url+metaPath);assert.equal(r.status,200);assert.equal((await r.json()).authorization_servers[0],config.oauth.issuer);
  assert.equal((await nativeFetch(daemon.url+metaPath)).status,404);
  for(const path of ['/health','/v1/pairing/complete','/v1/runs/prepare'])assert.equal((await nativeFetch(daemon.gateway.url+path)).status,404);
  const basic={'content-type':'application/json',accept:'application/json, text/event-stream'};
  const post=(body,headers=basic)=>nativeFetch(daemon.gateway.url+'/mcp',{method:'POST',headers,body:JSON.stringify(body)});
  const init={jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'local-test',version:'1'}}};
  r=await post(init);assert.equal(r.status,401);assert.ok(r.headers.get('www-authenticate').includes(`resource_metadata="${daemon.gateway.url}/.well-known/oauth-protected-resource/mcp"`));
  r=await post(init,{...basic,host:'attacker.invalid','x-forwarded-host':'attacker.invalid','x-forwarded-proto':'https'});assert.equal(r.status,401);assert.ok(!r.headers.get('www-authenticate').includes('attacker'));
  r=await post(init,{...basic,authorization:'Bearer fixture-token'});assert.equal(r.status,200);const session=r.headers.get('mcp-session-id');const headers={...basic,authorization:'Bearer fixture-token','mcp-session-id':session,'mcp-protocol-version':'2025-11-25'};
  assert.equal((await post({jsonrpc:'2.0',method:'notifications/initialized'},headers)).status,202);
  r=await post({jsonrpc:'2.0',id:2,method:'tools/list'},headers);const tools=(await r.json()).result.tools;assert.equal(tools.length,8);assert.ok(tools.every(t=>t.securitySchemes[0].type==='oauth2'));
  r=await post({jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'catalog',arguments:{schemaVersion:1}}},headers);assert.equal((await r.json()).result.structuredContent.data.tools.length,0);
  active=false;assert.equal((await post({jsonrpc:'2.0',id:4,method:'ping'},headers)).status,401);
  const oldPort=daemon.gateway.port;await daemon.close();assert.equal(existsSync(join(d,'run/daemon.json')),false);
  active=true;daemon=await startSecureDaemon({projectRoot:root,dataRoot:d});assert.ok(daemon.gateway.port>0);assert.equal((await post({jsonrpc:'2.0',id:5,method:'ping'},headers)).status,404);assert.ok(oldPort>0);
 }finally{await daemon?.close();globalThis.fetch=nativeFetch;}
});

test('actual normal main entry observes explicit disable and supported stop; no tunnel is started',{skip:!win},async()=>{
 const d=data();writeFileSync(join(d,'gateway.json'),JSON.stringify({schemaVersion:1,enabled:false}));
 const env={...process.env,MY_CENTCOM_PROJECT_ROOT:root,MY_CENTCOM_DATA_ROOT:d,MY_CENTCOM_PUBLISH_RUNTIME:'1',PORT:'0'};delete env.MY_CENTCOM_DEV_SMOKE;delete env.MY_CENTCOM_MODE;
 const child=spawn(process.execPath,[join(root,'apps/daemon/dist/bootstrap/main.js')],{cwd:root,env,windowsHide:true,stdio:['ignore','pipe','pipe']});let output='';child.stdout.on('data',c=>output+=c);child.stderr.on('data',()=>{});
 try{
  for(let i=0;i<100&&!existsSync(join(d,'run/daemon.json'));i++){if(child.exitCode!==null)break;await new Promise(r=>setTimeout(r,100));}
  assert.ok(output.includes('secure nonexecuting daemon'));const rt=JSON.parse(readFileSync(join(d,'run/daemon.json'),'utf8'));assert.equal(rt.gatewayPort,undefined);assert.equal(rt.tunnelConfigured,false);
  const r=await fetch(`http://127.0.0.1:${rt.port}/mcp`,{method:'POST',headers:{'content-type':'application/json'},body:'{}'});assert.equal(r.status,404);
 }finally{const {stop,productionSetupDeps}=await import('../../apps/daemon/dist/bootstrap/setup.js');stop(root,{...productionSetupDeps(),out:()=>{}},d);if(child.exitCode===null)await new Promise(r=>child.once('exit',r));}
});
