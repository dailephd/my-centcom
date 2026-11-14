import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import vm from 'node:vm';
import {buildSync} from 'esbuild';
import {chromium} from 'playwright';
import {PairedAuthority} from '../../apps/daemon/dist/projects/pairedAuthority.js';
import {InstalledCliRegistrations} from '../../apps/daemon/dist/plugins/registry/installedCliRegistration.js';
import {RemoteCliExecution} from '../../apps/daemon/dist/runs/remoteCliExecution.js';
import {DurableIntentCoordinator} from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';
import {CommandCenterRequestSchema} from '../../packages/contracts/dist/index.js';
import {createBoundedProcessHost} from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import {seed,gitPolicy,local,tool,project,origin,hash,facts} from '../fixtures/sw113Cli.mjs';

const base=resolve('.switchyard-dev/cache/sw113-contract',randomUUID());mkdirSync(base,{recursive:true});
test('B4 command center strict boundary: arbitrary paths, principal overrides, flags and unknown fields refuse',()=>{
 for(const input of [{schemaVersion:1,action:'select',projectId:'../unknown'}, {schemaVersion:1,action:'snapshot',principalId:'other'}, {schemaVersion:1,action:'run',toolId:tool,projectId:project,operationId:'op.git.status',arguments:{},requestId:'req.x',executablePath:'git.exe'}, {schemaVersion:1,action:'documentation',toolId:tool,section:'../../secrets'}])assert.equal(CommandCenterRequestSchema.safeParse(input).success,false);
});
test('B4 reviewed environments are trusted construction data; request environments and loader hooks remain refused',async()=>{
 const envRoot=join(base,'environment');mkdirSync(join(envRoot,'.git'),{recursive:true});
 const config={approvedProjectRoot:envRoot,approvedExecutablePath:process.execPath,approvedExecutableSha256:hash(readFileSync(process.execPath))};
 for(const key of ['PATH','COMSPEC','NODE_OPTIONS','PYTHONPATH','API_KEY'])assert.throws(()=>createBoundedProcessHost({...config,reviewedEnvironment:{[key]:'unsafe'}}));
 const stages=[],host=createBoundedProcessHost({...config,reviewedEnvironment:{GIT_CONFIG_NOSYSTEM:'1'},observer:{lifecycle:stage=>stages.push(stage),chunk(){}}});
 try{await assert.rejects(host.run({runId:'run.refused-environment',executablePath:process.execPath,args:['--version'],cwd:envRoot,environment:{SystemRoot:process.env.SystemRoot,GIT_CONFIG_GLOBAL:'untrusted'}}));assert.equal(stages.includes('PROCESS_SPAWNED'),false);}finally{await host.close();}
});
test('B4 authenticated snapshot, approved selection, documentation, exact consent and persisted revocation',{timeout:90000},async()=>{
 const {ledger,root,git,headers}=seed(join(base,'api'));const installed=new InstalledCliRegistrations(ledger),authority=new PairedAuthority({ledger,resolveVerifiedOperationEffect:()=>({verified:false,effectClass:'read'})});
 let offset=0;const remote=new RemoteCliExecution({ledger,installed,projectRoot:resolve('.'),dataRoot:base,telemetry:new ExecutionTelemetry(ledger),now:()=>Date.now()+offset}),app=createDaemonApp({mode:'secure',dependencies:{ledger,authority,installedCli:installed,remoteCli:remote,coordinator:new DurableIntentCoordinator(ledger,Date.now,authority)}});
 const call=payload=>app.inject({method:'POST',url:'/v1/connected-tools/center',headers,payload:{schemaVersion:1,...payload}});
 try{
  assert.equal((await app.inject({method:'POST',url:'/v1/connected-tools/center',payload:{schemaVersion:1,action:'snapshot'}})).statusCode,401);
  const empty=await call({action:'snapshot'});assert.equal(empty.statusCode,200);assert.deepEqual(empty.json().tools,[]);assert.equal(empty.json().connection.oauth,'NOT_VERIFIED');
  const before=hash(readFileSync('apps/daemon/src/plugins/registry/installedCliRegistration.ts'));
  const record=await gitPolicy(root,git);await installed.registerReviewed(record);assert.equal(hash(readFileSync('apps/daemon/src/plugins/registry/installedCliRegistration.ts')),before,'registration adds data without core edits');
  assert.equal((await call({action:'select',projectId:'project.unknown'})).statusCode,409);
  assert.equal((await call({action:'select',projectId:project})).json().selectedProject,project);
  const d=(await call({action:'documentation',toolId:tool,section:'status'})).json();assert.equal(hash(d.text),d.sha256);assert.equal(d.sourceVersion,'2.55.0.windows.5');
  const request={action:'run',toolId:tool,projectId:project,operationId:'op.git.status',arguments:{},requestId:'req.ungranted'};assert.equal((await call(request)).statusCode,409);
  await installed.decide(local,tool,'review');await installed.qualify(tool,{sha256:'a'.repeat(64),dependencyDigest:record.packageDigest,operations:Object.keys(JSON.parse(record.manifestJson).operations)});await installed.decide(local,tool,'enable');
  assert.equal((await call(request)).statusCode,409,'qualification and enablement grant nothing');
  const grant=await remote.consent(local,{principalId:local,toolId:tool,operationId:'op.git.status',effectClass:'read',warningVersion:'trusted-installed-cli-caller-v1'});
  offset=601000;assert.equal(remote.authority.authorize(local,project,tool,'op.git.status'),false,'expired exact grant refuses');assert.equal((await call({action:'snapshot'})).json().permissions.find(g=>g.grantId===grant).status,'EXPIRED');offset=0;
  assert.equal(remote.authority.authorize(local,project,tool,'op.git.status'),true);assert.equal(remote.authority.authorize(local,project,tool,'op.git.version'),false);
  const snap=(await call({action:'snapshot'})).json();assert.equal(snap.permissions.find(g=>g.grantId===grant).status,'GRANTED');assert.equal(snap.permissions.find(g=>g.grantId===grant).tier,'NOT_ISOLATED');
  assert.equal((await call({...request,arguments:{flags:'--help'}})).statusCode,409);assert.equal((await call({...request,projectId:'project.other'})).statusCode,409);
  assert.equal((await call({action:'revoke-grant',grantId:'grant.unknown'})).statusCode,409);assert.equal((await call({action:'revoke-grant',grantId:grant})).statusCode,200);assert.equal(remote.authority.authorize(local,project,tool,'op.git.status'),false);
  writeFileSync(join(root,'.git','config'),readFileSync(join(root,'.git','config'),'utf8')+'\n[include]\npath = external\n');assert.equal((await installed.inspect(tool)).identity,'STALE');assert.equal((await call(request)).statusCode,409);
 }finally{await app.close();await remote.close();ledger.close();}
});
test('B4 native dependency drift is stale before qualification; installed software is never modified',{timeout:60000},async()=>{
 const {ledger,root,git}=seed(join(base,'dependency'));const installed=new InstalledCliRegistrations(ledger);
 try{const record=await gitPolicy(root,git),dir=join(base,'reviewed-input');mkdirSync(dir);const path=join(dir,'dependency.bin');writeFileSync(path,'AAAA');
  record.reviewedPolicy.files=[facts(path)];record.packageDigest=hash(JSON.stringify(record.reviewedPolicy));await installed.registerReviewed(record);
  assert.equal((await installed.inspect(tool)).identity,'VERIFIED');assert.equal(ledger.installedCliRegistrations()[0].qualification,'NOT_VERIFIED');
  writeFileSync(path,'BBBB');assert.equal((await installed.inspect(tool)).identity,'STALE');await assert.rejects(installed.decide(local,tool,'review'));
 }finally{ledger.close();}
});
test('B4 real Chromium panel uses real worker validation and authenticated API; empty/offline/selection/docs/permissions/overflow',{timeout:120000},async()=>{
 const {ledger,root,git,headers}=seed(join(base,'browser'));const installed=new InstalledCliRegistrations(ledger),authority=new PairedAuthority({ledger,resolveVerifiedOperationEffect:()=>({verified:false,effectClass:'read'})});
 const remote=new RemoteCliExecution({ledger,installed,projectRoot:resolve('.'),dataRoot:base,telemetry:new ExecutionTelemetry(ledger)}),app=createDaemonApp({mode:'secure',dependencies:{ledger,authority,installedCli:installed,remoteCli:remote,coordinator:new DurableIntentCoordinator(ledger,Date.now,authority)}});
 let browser,offline=false,listener;const calls=[];
 const workerCode=buildSync({entryPoints:['apps/extension/src/background/secureWorker.ts'],bundle:true,write:false,format:'iife',platform:'browser',target:'es2022'}).outputFiles[0].text;
 const chrome={runtime:{id:'b'.repeat(32),getURL:p=>origin+'/'+p,onMessage:{addListener:fn=>listener=fn}},sidePanel:{setPanelBehavior:async()=>{}},action:{onClicked:{addListener(){}}}};
 const fetch=async(url,init)=>{if(offline)throw new TypeError('offline');calls.push({path:new URL(url).pathname,body:JSON.parse(init.body)});const r=await app.inject({method:init.method,url:new URL(url).pathname,headers:{...Object.fromEntries(new Headers(init.headers)),origin},payload:init.body});const response=new Response(r.body,{status:r.statusCode,headers:r.headers});Object.defineProperty(response,'url',{value:String(url)});return response;};
 const sandbox={chrome,fetch,URL,AbortSignal,TextEncoder,TextDecoder,crypto:globalThis.crypto,console,setTimeout,clearTimeout};vm.createContext(sandbox);vm.runInContext(workerCode,sandbox);
 const send=(m,sender={id:chrome.runtime.id,url:origin+'/sidepanel/index.html',origin,frameId:0})=>new Promise(r=>listener(m,sender,r));
 try{
  assert.equal((await send({type:'COMMAND_CENTER',request:{schemaVersion:1,action:'snapshot'},userActivation:false},{})).code,'SENDER_DENIED');
  ledger.insertChallenge('chal.browser',origin,hash('browser-code'),new Date(Date.now()+600000).toISOString());const paired=await send({type:'PAIR',port:41234,challengeId:'chal.browser',code:'browser-code'});assert.equal(paired.ok,true,JSON.stringify(paired));
  const beforeRefusal=calls.length;
  assert.equal((await send({type:'COMMAND_CENTER',request:{schemaVersion:1,action:'select',projectId:project},userActivation:false})).code,'NO_USER_ACTION');
  assert.equal((await send({type:'COMMAND_CENTER',request:{schemaVersion:1,action:'snapshot',principalId:local},userActivation:false})).ok,false);
  assert.equal(calls.length,beforeRefusal,'invalid or unactivated command-center requests never reach HTTP');
  // Pairing minted a new local principal. Bind the reviewed data to that exact connection.
  const who=calls.find(c=>c.path==='/v1/pairing/complete');assert.ok(who);
  const state=await send({type:'COMMAND_CENTER',request:{schemaVersion:1,action:'snapshot'},userActivation:false});const panelPrincipal=state.data.principalId;
  const r=await gitPolicy(root,git);r.ownerPrincipalId=panelPrincipal;
  browser=await chromium.launch({executablePath:resolve('.switchyard-dev/tools/browsers/chromium-1194/chrome-win/chrome.exe'),headless:true,env:{...process.env,TEMP:base,TMP:base}});const page=await browser.newPage({viewport:{width:320,height:740}});
  await page.exposeFunction('centerWorker',send);await page.setContent(readFileSync('apps/extension/src/sidepanel/index.html','utf8').replace(/<script[^>]*>[\s\S]*?<\/script>/g,''));
  await page.evaluate(()=>{window.chrome={runtime:{getManifest:()=>({version:'0.3.0'}),sendMessage:m=>window.centerWorker(m)},tabs:{query:async()=>[]}};});
  await page.addScriptTag({content:buildSync({entryPoints:['apps/extension/src/sidepanel/main.ts'],bundle:true,write:false,format:'iife',target:'es2022'}).outputFiles[0].text});
  await page.waitForFunction(()=>document.querySelector('#center-connection').textContent.startsWith('CONNECTED'));
  assert.match(await page.locator('#tools-list').textContent(),/No registered tools/);await installed.registerReviewed(r);await page.locator('#center-refresh').click();
  assert.match(await page.locator('#center-connection').textContent(),/OAuth: NOT_VERIFIED/);assert.equal(await page.locator('#diagnostics').isVisible(),false);
  await page.locator('summary').filter({hasText:'Connected Tools'}).click();await page.waitForFunction(()=>document.querySelector('#tools-list').textContent.includes('plugin.git-read'));
  assert.equal(await page.locator('#center-run').isDisabled(),true);await page.locator('#center-doc').click();await page.waitForFunction(()=>document.querySelector('#center-doc-text').textContent.includes('SHA-256'));
  await page.locator('#center-project').selectOption(project);await page.waitForFunction(()=>document.querySelector('#center-message').textContent.includes('Backend accepted'));
  const payloadCalls=calls.filter(c=>c.path.endsWith('/center'));assert.ok(payloadCalls.some(c=>c.body.action==='select'));assert.ok(payloadCalls.some(c=>c.body.action==='documentation'));
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'320px viewport has no page overflow');
  const retainedDocumentation=await page.locator('#center-doc-text').textContent(),retainedOperation=await page.locator('#center-operation').inputValue();await page.locator('#diag-btn').click();assert.equal(await page.locator('#diagnostics').isVisible(),true);await page.locator('#diag-btn').click();assert.equal(await page.locator('#center-doc-text').textContent(),retainedDocumentation);assert.equal(await page.locator('#center-operation').inputValue(),retainedOperation);
  offline=true;await page.locator('#center-refresh').click();await page.waitForFunction(()=>document.querySelector('#center-connection').textContent.includes('STALE'));assert.equal(await page.locator('#center-run').isDisabled(),true);offline=false;await page.locator('#center-refresh').click();await page.waitForFunction(()=>document.querySelector('#center-connection').textContent.startsWith('CONNECTED'));
  await page.screenshot({path:resolve('.switchyard-dev/cache/sw113-panel-320.png'),fullPage:true});writeFileSync(resolve('.switchyard-dev/cache/sw113-browser-evidence.json'),JSON.stringify({viewport:{width:320,height:740},worker:'real bundled secureWorker',backend:'real authenticated Fastify/SQLite',target:'headless rendered production panel; Chrome APIs modeled',observer:'NOT_VERIFIED',requests:payloadCalls.map(c=>c.body.action),overflow:false},null,2));
 }finally{await browser?.close();await app.close();await remote.close();ledger.close();}
});
