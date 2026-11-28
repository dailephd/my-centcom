import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {SqliteLedger,sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {PairedAuthority} from '../../apps/daemon/dist/projects/pairedAuthority.js';
import {DurableIntentCoordinator} from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import {RemoteCliExecution} from '../../apps/daemon/dist/runs/remoteCliExecution.js';
import {InstalledCliRegistrations} from '../../apps/daemon/dist/plugins/registry/installedCliRegistration.js';
import {inspectInstalledDependencies} from '../../apps/daemon/dist/plugins/registry/installedCliQualification.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {createGatewayServer} from '../../apps/daemon/dist/transports/mcp/gatewayServer.js';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';
import {buildSync} from 'esbuild';
import {chromium} from 'playwright';

const ROOT=resolve('.'),base=resolve('.switchyard-dev/cache/sw111-r1',randomUUID());mkdirSync(base,{recursive:true});const origin='chrome-extension://'+'b'.repeat(32);
function seed(file){const ledger=new SqliteLedger(join(base,file));ledger.insertProject('project.review',base,new Date().toISOString());ledger.insertChallenge('chal.review',origin,sha256Hex('code'),new Date(Date.now()+600000).toISOString());assert.equal(ledger.redeemPairing({challengeId:'chal.review',origin,codeSha256:sha256Hex('code'),nowMs:Date.now(),principalId:'prin.review',tokenSha256:sha256Hex('fixture-local-bearer'),tokenExpiresAtIso:new Date(Date.now()+3600000).toISOString()}),'OK');const authority=new PairedAuthority({ledger,resolveVerifiedOperationEffect:()=>({verified:false,effectClass:'read'})});return {ledger,authority};}
test('RSP-007 gateway audit must commit before execution port effects and after protected disclosure',async()=>{
 const {ledger,authority}=seed('gateway.db');let effects=0;
 try{const claims={issuer:'https://issuer.example.invalid',subject:'audit',audience:'https://gateway.example.invalid/mcp',expiresAt:Date.now()+600000,scopes:['centcom:run_read'],epoch:0,revocationChecked:true},verifier={issuer:claims.issuer,audience:claims.audience,verify:async()=>claims},p=await authority.authenticateRemote(verifier,'fixture');
  const execution={authorized:async()=>true,request:async()=>{effects++;return {runId:'run.fixture',state:'QUEUED',acceptedAt:new Date().toISOString(),replayed:false};}},server=createGatewayServer({authority,ledger,verifier,execution}),input={schemaVersion:1,tool_id:'plugin.fixture',project_id:'project.review',operation_id:'op.read',arguments:{},request_id:'req.one'},call=()=>server.handle('tools/call',{name:'run_read',arguments:input},p,'fixture');
  const append=ledger.appendGatewayAudit.bind(ledger);ledger.appendGatewayAudit=()=>{throw new Error('disk failed');};const denied=await call();assert.equal(denied.result.isError,true);assert.equal(denied.result.structuredContent.details.reason,'AUDIT_UNAVAILABLE');assert.equal(effects,0);
  ledger.appendGatewayAudit=append;assert.equal((await call()).result.isError,false);assert.equal(effects,1);
  let audits=0;ledger.appendGatewayAudit=(...args)=>{if(++audits===2)throw new Error('post-effect audit failed');return append(...args);};const noDisclosure=await call();assert.equal(noDisclosure.result.isError,true);assert.equal(noDisclosure.result.structuredContent.details.reason,'AUDIT_UNAVAILABLE');assert.equal(effects,2,'an authorized pre-audited effect cannot be undone by a later disk failure');
 }finally{ledger.close();}
});
test('B5 result disclosure rechecks revocation across awaited retrieval and the final audit write',async()=>{
 for(const phase of ['control','retrieval','audit']){
  const {ledger,authority}=seed('result-revocation-'+phase+'.db');
  try{
   const claims={issuer:'https://issuer.example.invalid',subject:'result-'+phase,audience:'https://gateway.example.invalid/mcp',expiresAt:Date.now()+600000,scopes:['centcom:run_read'],epoch:0,revocationChecked:true};
   const verifier={issuer:claims.issuer,audience:claims.audience,verify:async()=>claims};
   const principal=await authority.authenticateRemote(verifier,'fixture');
   let allowed=true,release,entered;
   const pending=new Promise(resolve=>{release=resolve;}),started=new Promise(resolve=>{entered=resolve;});
   const secret='B5_RESULT_MUST_BE_WITHHELD';
   // Declared C05/C08 port fixture: production C10 and real C03/C09 remain in use.
   const execution={authorized:async()=>allowed,request:async()=>{entered();await pending;return {resultId:'return.fixture',text:secret,sha256:sha256Hex(secret),provenance:[],omissions:[],freshness:'NOT_VERIFIED'};}};
   const server=createGatewayServer({authority,ledger,verifier,execution});
   const append=ledger.appendGatewayAudit.bind(ledger);let writes=0;
   ledger.appendGatewayAudit=(...args)=>{const result=append(...args);if(++writes===2&&phase==='audit')allowed=false;return result;};
   const retrieval=server.handle('tools/call',{name:'read_result',arguments:{schemaVersion:1,run_id:'run.fixture'}},principal,'fixture');
   await started;if(phase==='retrieval')allowed=false;release();
   const reply=(await retrieval).result;
   assert.equal(writes,2,'pre-effect and disclosure audit both use real SQLite');
   assert.equal(reply.isError,phase!=='control');
   if(phase==='control')assert.equal(reply.structuredContent.data.text,secret);
   else{assert.equal(reply.structuredContent.details.reason,'DENIED');assert.ok(!JSON.stringify(reply).includes(secret),'revocation withholds result bytes');}
  }finally{ledger.close();}
 }
});

test('RSP-002/007/008 real Connected Tools review uses local auth, exact consent, explicit acknowledgement and status',{timeout:90000},async()=>{
 const {ledger,authority}=seed('panel.db');let browser,app,remote;
 try{const installed=new InstalledCliRegistrations(ledger),pkg=resolve('.my-dev-kit-workflow/tools/full/mdk-1.15.0-orch-1.7.0/node_modules/@dailephd/my-dev-kit');await installed.discover({packageRoot:pkg,executablePath:process.execPath,projectId:'project.review',ownerPrincipalId:'prin.review'});await installed.decide('prin.review','plugin.my-dev-kit','review');const closure=inspectInstalledDependencies(pkg);await installed.qualify('plugin.my-dev-kit',{sha256:'c'.repeat(64),dependencyDigest:closure.digest,operations:installed.registry.get('plugin.my-dev-kit').operations.map(o=>o.operationId)});
  const identity=ledger.remotePrincipal('https://issuer.example.invalid','panel-user',0);remote=new RemoteCliExecution({ledger,installed,projectRoot:ROOT,dataRoot:base,telemetry:new ExecutionTelemetry(ledger),remoteIssuer:'https://issuer.example.invalid'});
  app=createDaemonApp({mode:'secure',dependencies:{authority,ledger,coordinator:new DurableIntentCoordinator(ledger,Date.now,authority),installedCli:installed,remoteCli:remote}});
  const headers={origin,authorization:'Bearer fixture-local-bearer'};
  assert.equal((await app.inject({method:'POST',url:'/v1/connected-tools/trusted',headers:{origin,authorization:'Bearer model-token'},payload:{schemaVersion:1,action:'list'}})).statusCode,401);
  assert.equal((await app.inject({method:'POST',url:'/v1/connected-tools/trusted',headers,payload:{schemaVersion:1,action:'consent',principalId:identity.principalId,toolId:'plugin.my-dev-kit',operationId:'op.mdk.search',effectClass:'read',warningVersion:'trusted-installed-cli-caller-v1',acknowledged:true,approval:true}})).statusCode,400);
  browser=await chromium.launch({executablePath:resolve('.switchyard-dev/tools/browsers/chromium-1194/chrome-win/chrome.exe'),headless:true,env:{...process.env,TEMP:base,TMP:base},args:['--disable-gpu','--no-first-run']});const page=await browser.newPage();let consents=0;
  await page.exposeFunction('reviewBackend',async m=>{
   if(m.type==='CONNECTED_TOOLS'){try{if(m.action!=='list')await installed.decide('prin.review',m.toolId,m.action);return {ok:true,type:m.type,data:{tools:await installed.list('prin.review')}};}catch{return {ok:false,code:'REGISTRATION_REFUSED'};}}
   if(m.type==='TRUSTED_CLI_REVIEW'){if(m.review.action==='consent')consents++;const r=await app.inject({method:'POST',url:'/v1/connected-tools/trusted',headers,payload:m.review});return r.statusCode===200?{ok:true,type:m.type,data:r.json()}:{ok:false,code:'REGISTRATION_REFUSED'};}
   return {ok:false,code:'NOT_PAIRED'};
  });
  await page.setContent(readFileSync('apps/extension/src/sidepanel/index.html','utf8').replace(/<script[^>]*>[\s\S]*?<\/script>/g,''));await page.evaluate(()=>{window.chrome={runtime:{getManifest:()=>({version:'0.3.0'}),sendMessage:m=>window.reviewBackend(m)},tabs:{query:async()=>[]}};});const bundle=buildSync({entryPoints:['apps/extension/src/sidepanel/main.ts'],bundle:true,write:false,format:'iife',target:'es2022'}).outputFiles[0].text;await page.addScriptTag({content:bundle});await page.locator('summary').filter({hasText:'Connected Tools'}).click();await page.locator('#tools-refresh').click();await page.waitForFunction(()=>document.querySelector('#tools-list').textContent.includes('QUALIFIED'));
  assert.match(await page.locator('#tools-list').textContent(),/QUALIFIED; disabled/);await page.locator('#tools-list button').filter({hasText:/^enable$/}).click();await page.waitForFunction(()=>document.querySelector('#tools-list').textContent.includes('enabled, exact consent still required'));
  assert.match(await page.locator('#tools-trusted').textContent(),/ordinary filesystem and network privileges/);const button=page.locator('#tools-trusted button').filter({hasText:/^Consent READ:.*op\.mdk\.search$/});await button.click();assert.equal(consents,0);await page.locator('#tools-trusted input[type=checkbox]').check();await button.click();await page.waitForFunction(()=>document.querySelector('#tools-refusal').textContent.includes('Exact operation consent recorded'));assert.equal(consents,1);assert.equal(remote.authority.authorize(identity.principalId,'project.review','plugin.my-dev-kit','op.mdk.search'),true);assert.equal(remote.authority.authorize(identity.principalId,'project.review','plugin.my-dev-kit','op.mdk.index-refresh'),false);
  await page.locator('#tools-list button').filter({hasText:/^disable$/}).click();await page.waitForFunction(()=>document.querySelector('#tools-list').textContent.includes('disabled'));assert.equal(remote.authority.authorize(identity.principalId,'project.review','plugin.my-dev-kit','op.mdk.search'),false);assert.equal(ledger.pendingInstalledCliRuns('project.review','plugin.my-dev-kit').length,0,'review controls do not dispatch CLI work');
 }finally{await browser?.close();await app?.close();await remote?.close();ledger.close();}
});
