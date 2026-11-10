import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { startMockResponses } from '../fixtures/sw074MockResponsesServer.mjs';
import { startReturnPageServer } from '../fixtures/b05ReturnPage.mjs';
import { REVIEWED_AGENT_BUILDS, stagedEntrypointOf } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { findGit } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
const root = fs.realpathSync.native(path.resolve(import.meta.dirname, '../..'));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
test('SW-091 production daemon + real Codex MCP + real extension approval + explicit trusted consent + proposal-only copy', { timeout: 240000 }, async () => {
  const run = path.join(root, '.switchyard-dev/cache/sw091', crypto.randomBytes(6).toString('hex')); fs.mkdirSync(run, { recursive: true });
  const repo = path.join(run, 'repo'); fs.mkdirSync(path.join(repo, 'src'), { recursive: true }); fs.mkdirSync(path.join(repo, 'tests'));
  const buggy = 'export const add = (a, b) => a - b;\n'; const fixed = 'export const add = (a, b) => a + b;\n';
  fs.writeFileSync(path.join(repo, 'package.json'), '{"type":"module"}'); fs.writeFileSync(path.join(repo, 'src/calc.js'), buggy);
  fs.writeFileSync(path.join(repo, 'tests/calc.test.js'), "import {test} from 'node:test'; import assert from 'node:assert/strict'; import {add} from '../src/calc.js'; test('positive',()=>assert.equal(add(2,3),5)); test('negative',()=>assert.equal(add(-2,-3),-5)); test('zero',()=>assert.equal(add(0,3),3));\n");
  const git = (...args) => execFileSync(findGit(), ['-C', repo, '-c', 'core.autocrlf=false', ...args], { windowsHide: true, encoding: 'utf8' }).trim();
  git('init', '-q'); git('add', '.'); git('-c', 'user.name=test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'defect'); const head = git('rev-parse', 'HEAD');
  const mock = await startMockResponses(); let sourceObserved = false;
  mock.setScript([{ tool: 'read_project_text', arguments: { path: 'src/calc.js' } }, { tool: 'propose_change', arguments: (body) => {
    sourceObserved = JSON.stringify(body.input).includes(buggy.trim());
    return { summary: 'Fix addition for positive and negative inputs', operations: [{ op: 'modify', path: 'src/calc.js', preimageSha256: sha(buggy), content: fixed }] };
  } }], '{"status":"PROPOSAL_SUBMITTED","verification":"PENDING_TRUSTED_WORKFLOW"}');
  const codex = stagedEntrypointOf(path.join(root, '.switchyard-data/agents'), REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64']); assert.ok(fs.existsSync(codex));
  const cfg = path.join(run, 'daemon.json'); fs.writeFileSync(cfg, JSON.stringify({ root, repo, dataRoot: path.join(root, '.switchyard-data', 'sw091-' + path.basename(run)), mockPort: mock.port, codex, includeStrict: true }));
  const messages = []; let errors = '';
  const startChild = () => {
    const c = spawn(process.execPath, [path.join(root, 'tests/fixtures/sw091Daemon.mjs'), cfg], { cwd: root, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    c.on('message', (m) => messages.push(m)); c.stderr.on('data', (d) => { errors += d; }); return c;
  };
  let child = startChild();
  const message = async (type) => { const end = Date.now() + 60000; while (Date.now() < end) { const m = messages.find((m) => m.type === type); if (m) return m; if (child.exitCode !== null) throw new Error(errors); await sleep(100); } throw new Error('daemon timeout ' + errors); };
  let context, pageServer;
  try {
    await message('ready'); const pages = await startReturnPageServer(); pageServer = pages.server;
    const ext = path.join(run, 'extension'); execFileSync(process.execPath, [path.join(root, 'apps/extension/scripts/build.mjs'), '--secure', '--out-dir=' + ext, '--capture-test-origin=http://127.0.0.1:' + pages.port], { windowsHide: true });
    const { chromium } = await import('playwright'); const temp = path.join(run, 'temp'); fs.mkdirSync(temp);
    const browserOptions = { executablePath: path.join(root, '.switchyard-dev/tools/browsers/chromium-1194/chrome-win/chrome.exe'), headless: false, env: { ...process.env, TEMP: temp, TMP: temp }, args: ['--headless=new', '--disable-gpu', '--no-first-run', '--disk-cache-dir=' + path.join(run, 'cache'), '--disable-extensions-except=' + ext, '--load-extension=' + ext] };
    context = await chromium.launchPersistentContext(path.join(run, 'profile'), browserOptions);
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker'); const origin = 'chrome-extension://' + worker.url().split('/')[2];
    child.send({ type: 'session', origin }); let session = await message('session'); assert.equal(session.ok, true, JSON.stringify(session));
    for (let n = 0; n < 200; n++) { if (await worker.evaluate(() => typeof chrome?.runtime?.sendNativeMessage === 'function').catch(() => false)) break; await sleep(50); }
    // Only the native bootstrap transport is simulated: the session is issued by the real daemon for this extension principal. No production installation or registry is touched.
    await worker.evaluate((s) => { chrome.runtime.sendNativeMessage = (_host, _request, cb) => cb({ v: 1, ok: true, type: 'CONNECTED', port: s.port, bearerToken: s.bearerToken, expiresAt: s.expiresAt, installationId: s.installationId, daemonStarted: false }); }, session);
    let panel = await context.newPage(); await panel.goto(origin + '/sidepanel/index.html');
    const page = await context.newPage(); await page.goto('http://127.0.0.1:' + pages.port + '/coding'); await page.evaluate(() => { document.getElementById('lit').textContent = 'Fix addition in src/calc.js. Inspect it and propose a correction.'; window.pick('lit'); }); await page.bringToFront();
    await panel.click('#wf-capture'); await panel.waitForFunction(() => document.getElementById('wf-status').textContent.startsWith('Captured'), { timeout: 30000 });
    await panel.check('#wf-coding-mode');
    await panel.selectOption('#wf-op', { label: await panel.locator('#wf-op option').filter({ hasText: 'op.coding' }).first().textContent() });
    const headers = { origin, authorization: 'Bearer '+session.bearerToken, 'content-type': 'application/json' };
    const post = (url, body, over={}) => fetch('http://127.0.0.1:'+session.port+url,{method:'POST',headers:{...headers,...over},body:JSON.stringify(body)});
    const target = {schemaVersion:1,projectId:'project.sw082',pluginId:'plugin.sw082',operationId:'op.coding'};
    const curBefore=await(await post('/v1/workflow/current',{schemaVersion:1})).json();
    const startUrl='/v1/captures/'+curBefore.capture.captureId+'/coding';
    assert.equal((await post(startUrl,{...target,executionMode:'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY'})).status,403);
    assert.equal((await post(startUrl,{...target,consent:true})).status,400);
    assert.equal((await post('/v1/coding/trusted-consent',{...target,action:'accept',consent:true})).status,400);
    assert.equal((await post('/v1/coding/trusted-consent',{...target,action:'status'},{authorization:'Bearer forged'})).status,401);
    assert.equal((await post('/v1/coding/trusted-consent',{...target,action:'status'},{origin:'chrome-extension://'+'b'.repeat(32)})).status,403);
    await panel.selectOption('#model-mode','TRUSTED_LOCAL_CLI_PROPOSAL_ONLY');
    await panel.waitForFunction(()=>document.getElementById('trusted-status').textContent.includes('Disabled - separate consent required')&&document.getElementById('trusted-status').textContent.includes('SHA-256'));
    assert.equal(await panel.isDisabled('#wf-primary'),true);assert.match(await panel.textContent('#trusted-warning'),/normal OS-level file and network access/);
    await panel.check('#trusted-ack');await panel.click('#trusted-accept');await panel.waitForFunction(()=>document.getElementById('trusted-status').textContent.startsWith('Enabled'));
    await panel.waitForFunction(()=>!document.getElementById('wf-primary').disabled);await panel.click('#wf-primary');
    await panel.waitForFunction(() => !document.getElementById('coding-copy-proposal').hidden, { timeout: 100000 });
    assert.equal(mock.requests[0].body.model,'gpt-6.1-sol');assert.equal(sourceObserved, true, 'the scripted endpoint received actual source from Codex'); assert.ok(mock.toolOutputs().some((o) => JSON.stringify(o).includes('proposal')));
    assert.deepEqual(mock.toolNames().sort(), ['functions/list_mcp_resource_templates', 'functions/list_mcp_resources', 'functions/read_mcp_resource', 'functions/request_user_input', 'mcp__centcom_project/get_project_file_metadata', 'mcp__centcom_project/list_project_entries', 'mcp__centcom_project/propose_change', 'mcp__centcom_project/read_project_text'].sort());
    assert.match(await panel.textContent('#coding-diff'), /a - b/); assert.match(await panel.textContent('#coding-diff'), /a \+ b/);
    const currentResponse = await fetch(`http://127.0.0.1:${session.port}/v1/workflow/current`, { method: 'POST', headers: { origin, authorization: 'Bearer ' + session.bearerToken, 'content-type': 'application/json' }, body: '{"schemaVersion":1}' });
    const current = await currentResponse.json(); let runId = current.run.runId;
    const statusRequest = async (bearer = session.bearerToken, id = runId) => fetch(`http://127.0.0.1:${session.port}/v1/coding/${id}/status`, { method: 'POST', headers: { origin, authorization: 'Bearer ' + bearer, 'content-type': 'application/json' }, body: '{"schemaVersion":1}' });
    assert.equal((await statusRequest('invalid')).status, 401);
    const status = await (await statusRequest()).json(); let proposal = status.proposals[0];
    const action = async (effect, digest = proposal.digest, id = runId) => fetch(`http://127.0.0.1:${session.port}/v1/coding/${id}/action`, { method: 'POST', headers: { origin, authorization: 'Bearer ' + session.bearerToken, 'content-type': 'application/json' }, body: JSON.stringify({ schemaVersion: 1, proposalId: proposal.proposalId, digest, action: effect }) });
    assert.equal((await action('apply', '0'.repeat(64))).status, 403, 'changed review digest is refused');
    assert.equal((await action('apply', proposal.digest, 'run.' + '0'.repeat(32))).status, 404, 'foreign run refused');
    assert.equal((await action('test')).status, 403, 'tests cannot be authorized before apply');
    assert.equal((await action('commit')).status, 403, 'commit cannot precede verified tests');
    assert.equal((await action('finalize')).status, 403, 'an incomplete result cannot be sealed');
    await panel.screenshot({ path: path.join(run, 'proposal.png') });
    // Path A: terminal unverified proposal, no apply/test/Git/commit dispatch.
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await panel.click('#coding-copy-proposal');
    await panel.waitForFunction(() => document.getElementById('coding-status').textContent.includes('Copied raw proposal'));
    const unverified = await panel.textContent('#coding-result');
    assert.match(unverified, /PROPOSAL_ONLY_UNVERIFIED/); assert.match(unverified, /NOT TESTED; NOT APPLIED/); assert.match(unverified, /preimage=/); assert.match(unverified, /a - b/); assert.match(unverified, /a \+ b/);
    assert.equal(await panel.evaluate(() => navigator.clipboard.readText()), unverified.replace(/\r?\n/g, '\r\n'));
    const proposalOnlyState = await (await statusRequest()).json();
    assert.equal(proposalOnlyState.proposals[0].proposalResult.text,unverified);assert.equal(proposalOnlyState.proposals[0].proposalResult.sha256,sha(unverified));assert.equal(proposalOnlyState.proposals[0].proposalResult.bytes,Buffer.byteLength(unverified,'utf8'));assert.equal(proposalOnlyState.proposals[0].result, null);assert.equal(proposalOnlyState.proposals[0].proposalResult.kind,'PROPOSAL_ONLY_UNVERIFIED');
    assert.deepEqual(proposalOnlyState.proposals[0].actions.map(a=>a.action),['proposal']);
    assert.equal((await action('apply')).status,403);assert.equal((await action('test')).status,403);assert.equal((await action('commit')).status,403);
    assert.equal((await (await action('proposal')).json()).duplicate,true);
    await panel.reload();await panel.waitForFunction(()=>document.getElementById('coding-result').textContent.includes('PROPOSAL_ONLY_UNVERIFIED'));
    assert.equal(await panel.textContent('#coding-result'),unverified);assert.equal(git('status','--porcelain'),'');
    fs.writeFileSync(path.join(run,'proposal-only.txt'),unverified);await panel.screenshot({path:path.join(run,'proposal-only.png')});
    fs.writeFileSync(path.join(run,'proposal-only-wire.json'),JSON.stringify({requests:mock.requests,responses:mock.responses},null,2));

    assert.equal(proposal.executionMode,'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY');
    assert.equal(await panel.isHidden('#coding-primary'),true);
    const dbFile=path.join(root,'.switchyard-data','sw091-'+path.basename(run),'secure-ledger.db');
    const db=new DatabaseSync(dbFile,{readOnly:true});try {
      const grants=db.prepare('SELECT operation FROM coding_grants WHERE run_id=?').all(runId).map(x=>x.operation).sort();assert.deepEqual(grants,['INSPECT','PROPOSE']);
      assert.equal(db.prepare('SELECT count(*) AS n FROM run_launches WHERE run_id=?').get(runId).n,1);
      let previous=sha('coding-events:genesis');for(const r of db.prepare('SELECT * FROM coding_events ORDER BY seq').all()){assert.equal(r.prev_sha256,previous);assert.equal(r.record_sha256,sha(JSON.stringify([r.at,r.run_id,r.subject_kind,r.subject_id,r.event,r.decision,r.detail_json,previous])));previous=r.record_sha256;}
      const modes=db.prepare("SELECT event,detail_json FROM coding_events WHERE run_id=? AND event IN ('MODEL_MODE_BOUND','TRUSTED_CLI_LAUNCH_AUTHORIZED')").all(runId);assert.equal(modes.length,2);fs.writeFileSync(path.join(run,'mode-evidence.json'),JSON.stringify(modes,null,2));
    }finally{db.close();}
    const reqs=mock.requests.length;
    // Browser/worker restart: same immutable bytes, no redispatch.
    await context.close();context=await chromium.launchPersistentContext(path.join(run,'profile'),browserOptions);
    const nextWorker=context.serviceWorkers()[0]??await context.waitForEvent('serviceworker');
    await nextWorker.evaluate(s=>{chrome.runtime.sendNativeMessage=(_h,_r,cb)=>cb({v:1,ok:true,type:'CONNECTED',port:s.port,bearerToken:s.bearerToken,expiresAt:s.expiresAt,installationId:s.installationId,daemonStarted:false});},session);
    panel=await context.newPage();await panel.goto(origin+'/sidepanel/index.html');await panel.waitForFunction(()=>document.getElementById('coding-result').textContent.includes('PROPOSAL_ONLY_UNVERIFIED'));
    assert.equal(await panel.textContent('#coding-result'),unverified);assert.equal(mock.requests.length,reqs);
    await panel.selectOption('#model-mode','TRUSTED_LOCAL_CLI_PROPOSAL_ONLY');await panel.waitForFunction(()=>document.getElementById('trusted-status').textContent.startsWith('Enabled'));
    await panel.click('#trusted-revoke');await panel.waitForFunction(()=>document.getElementById('trusted-status').textContent.startsWith('Disabled'));
    assert.equal((await post(startUrl,{...target,executionMode:'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY'})).status,403);assert.equal(mock.requests.length,reqs);
    // Restart expires consent independently of UI, but retains snapshot.
    const old=await(await post('/v1/coding/trusted-consent',{...target,action:'status'})).json();
    const cfgValue=JSON.parse(fs.readFileSync(cfg,'utf8'));cfgValue.port=session.port;fs.writeFileSync(cfg,JSON.stringify(cfgValue));
    const dead=new Promise(resolve=>child.once('exit',resolve));child.kill();await dead;messages.length=0;child=startChild();await message('ready');
    assert.equal((await post('/v1/coding/trusted-consent',{...target,action:'accept',challenge:old.challenge,warningVersion:old.warningVersion})).status,403);
    await panel.reload();await panel.waitForFunction(()=>document.getElementById('coding-result').textContent.includes('PROPOSAL_ONLY_UNVERIFIED'));assert.equal(await panel.textContent('#coding-result'),unverified);
    assert.equal(mock.requests.length,reqs);
    // New daemon requires new explicit consent. Exercise actual CLI cancellation.
    const makeCapture=async(name,plugin='plugin.sw082',operation='op.coding')=>{
      await panel.click('#wf-dismiss');await panel.waitForFunction(()=>document.getElementById('coding-review').hidden);
      const page=await context.newPage();await page.goto('http://127.0.0.1:'+pages.port+'/'+name);await page.evaluate(n=>{document.getElementById('lit').textContent=n;window.pick('lit');},name);await page.bringToFront();
      await panel.click('#wf-capture');await panel.waitForFunction(()=>document.getElementById('wf-status').textContent.startsWith('Captured'));
      await panel.check('#wf-coding-mode');
      await panel.selectOption('#wf-op',{label:await panel.locator('#wf-op option').filter({hasText:operation}).first().textContent()});
      return (await(await post('/v1/workflow/current',{schemaVersion:1})).json()).capture.captureId;
    };
    const cancelCapture=await makeCapture('cancel-scripted-cli');
    await panel.selectOption('#model-mode','TRUSTED_LOCAL_CLI_PROPOSAL_ONLY');await panel.waitForFunction(()=>document.getElementById('trusted-status').textContent.startsWith('Disabled')&&document.getElementById('trusted-status').textContent.includes('SHA-256'));
    await panel.check('#trusted-ack');await panel.click('#trusted-accept');await panel.waitForFunction(()=>document.getElementById('trusted-status').textContent.startsWith('Enabled'));
    mock.setScript(Array.from({length:500},()=>({tool:'read_project_text',arguments:{path:'src/calc.js'}})));
    await panel.waitForFunction(()=>!document.getElementById('wf-primary').disabled);await panel.click('#wf-primary');
    let cancelId;for(let n=0;n<400;n++){const c=await(await post('/v1/workflow/current',{schemaVersion:1})).json();cancelId=c.run?.runId;if(['STARTING','RUNNING'].includes(c.run?.lifecycleState)&&mock.requests.length>0)break;await sleep(25);}
    assert.ok(cancelId);const cancelled=await post('/v1/runs/'+cancelId+'/cancel',{schemaVersion:1,reason:'explicit scripted cancellation'});assert.ok([200,202].includes(cancelled.status), await cancelled.text());
    let cancelState;for(let n=0;n<400;n++){cancelState=(await(await post('/v1/workflow/current',{schemaVersion:1})).json()).run?.lifecycleState;if(['CANCELLED','FAILED'].includes(cancelState))break;await sleep(25);}assert.equal(cancelState,'CANCELLED');
    const cancelDb=new DatabaseSync(dbFile,{readOnly:true});try{
      const outcome=cancelDb.prepare('SELECT process_outcome,tree_terminated,child_token_verified FROM run_outcomes WHERE run_id=?').get(cancelId);assert.equal(outcome.process_outcome,'CANCELLED');assert.equal(outcome.tree_terminated,1);assert.equal(outcome.child_token_verified,1);
      const evidence=cancelDb.prepare('SELECT classification_json FROM execution_evidence WHERE run_id=?').get(cancelId);assert.ok(evidence);fs.writeFileSync(path.join(run,'cancel-evidence.json'),JSON.stringify({runId:cancelId,state:cancelState,evidence,outcome},null,2));
    }finally{cancelDb.close();}
    // Strict profile remains blocked BEFORE Codex creation, despite trusted consent for another operation.
    const strictCapture=await makeCapture('strict-must-refuse','plugin.strict','op.strict');
    await panel.selectOption('#model-mode','STRICT_ISOLATED');
    const strictResponse=await(await post('/v1/captures/'+strictCapture+'/coding',{schemaVersion:1,projectId:'project.sw082',pluginId:'plugin.strict',operationId:'op.strict'})).json();
    let strictState;for(let n=0;n<300;n++){strictState=(await(await post('/v1/workflow/current',{schemaVersion:1})).json()).run?.lifecycleState;if(strictState==='FAILED')break;await sleep(25);}assert.equal(strictState,'FAILED');
    const strictDb=new DatabaseSync(dbFile,{readOnly:true});try{
      assert.equal(strictDb.prepare('SELECT count(*) AS n FROM run_launches WHERE run_id=?').get(strictResponse.runId).n,0);
      const states=strictDb.prepare('SELECT reason FROM run_events WHERE run_id=?').all(strictResponse.runId);assert.ok(states.some(x=>x.reason.includes('MODEL_BOUNDARY_UNVERIFIED')));fs.writeFileSync(path.join(run,'strict-refusal.json'),JSON.stringify({runId:strictResponse.runId,states,launches:0},null,2));
    }finally{strictDb.close();}
    const poisonedCapture=await makeCapture('reject-unreviewed-cli-config');
    const home=path.join(root,'.switchyard-data/execution',sha(cfgValue.dataRoot.toLowerCase()).slice(0,24),'child-tmp/agent-home/plugin.sw082/codex');
    fs.writeFileSync(path.join(home,'config.toml'),'[mcp_servers.unreviewed]\ncommand = "not-authorized"\n',{flag:'wx'});
    const callsBeforePoison=mock.requests.length;
    const poisoned=await(await post('/v1/captures/'+poisonedCapture+'/coding',{...target,executionMode:'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY'})).json();
    let poisonedState;for(let n=0;n<300;n++){poisonedState=(await(await post('/v1/workflow/current',{schemaVersion:1})).json()).run?.lifecycleState;if(poisonedState==='FAILED')break;await sleep(25);}assert.equal(poisonedState,'FAILED');
    const poisonDb=new DatabaseSync(dbFile,{readOnly:true});try{assert.equal(poisonDb.prepare('SELECT count(*) AS n FROM run_launches WHERE run_id=?').get(poisoned.runId).n,0);assert.ok(poisonDb.prepare('SELECT reason FROM run_events WHERE run_id=?').all(poisoned.runId).some(x=>x.reason?.includes('TRUSTED_CLI_CONFIG_UNREVIEWED')));}finally{poisonDb.close();}assert.equal(mock.requests.length,callsBeforePoison);
    fs.writeFileSync(path.join(run,'acceptance.json'),JSON.stringify({mode:proposal.executionMode,inference:0,originalUnchanged:git('status','--porcelain')==='',requests:mock.requests,inventory:mock.toolInventory(),proposal:unverified,restartRecovered:true,revocationRefused:true},null,2));
  } finally {
    fs.writeFileSync(path.join(run,'diagnostics.json'),JSON.stringify({errors,messages:messages.map(m=>m.type),requests:mock.requests},null,2));
    await context?.close();pageServer?.closeAllConnections();pageServer?.close();if(child.connected)child.send({type:'close'});await mock.close();
  }
});
