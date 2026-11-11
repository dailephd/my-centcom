import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync,execFileSync} from 'node:child_process';
const root=fs.realpathSync.native(path.resolve(import.meta.dirname,'../..'));
test('mandatory Windows confidentiality gate: actual test identity denies sibling agent-home reads', {timeout:60000},()=>{
  const output=path.join(root,'.switchyard-dev/cache/sw083');fs.mkdirSync(output,{recursive:true});
  const probe=spawnSync(process.execPath,[path.join(root,'tests/fixtures/sw082SiblingHomeProbe.mjs')],{cwd:root,windowsHide:true,encoding:'utf8',timeout:30000,env:{...process.env,TEMP:output,TMP:output}});
  fs.writeFileSync(path.join(output,'mandatory-sibling-gate.txt'),String(probe.stdout??'')+String(probe.stderr??''));
  const line=String(probe.stdout??'').trim().split(/\r?\n/).findLast(s=>s.startsWith('{'));
  const observed=line?JSON.parse(line):undefined;
  if(observed?.base){
    const relative=path.relative(path.join(root,'.switchyard-dev/cache/sw082'),fs.realpathSync.native(observed.base));
    assert.match(relative,/^boundary-[a-f0-9]{10}$/);
    const pending=[observed.base];
    while(pending.length){const current=pending.pop(),st=fs.lstatSync(current);assert.equal(st.isSymbolicLink(),false,'cleanup never follows a filesystem alias');if(st.isDirectory())pending.push(...fs.readdirSync(current).map(n=>path.join(current,n)));else assert.equal(st.nlink,1,'cleanup never changes a hard-linked external file');}
    const restored=execFileSync(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoProfile','-NonInteractive','-File',path.join(root,'tests/fixtures/sw083RestoreProbe.ps1'),'-Root',observed.base],{windowsHide:true,encoding:'utf8',env:{...process.env,TEMP:output,TMP:output}});
    fs.writeFileSync(path.join(output,'mandatory-gate-restoration.txt'),restored);
  }
  assert.ok(observed,'the real probe must report durable process evidence');
  assert.equal(observed.result.identity,'RESTRICTED_LOW_INTEGRITY');
  assert.equal(observed.result.treeTerminated,true);
  assert.equal(observed.result.passed,true,'SIBLING_HOME_EXPOSURE: an actual untrusted test could read the synthetic sibling home. Production TEST must remain blocked.');
  assert.equal(probe.status,0);
});
test('mandatory Windows network gate: actual untrusted test identity has no loopback authority', {timeout:60000},()=>{
  const output=path.join(root,'.switchyard-dev/cache/sw083');
  const probe=spawnSync(process.execPath,[path.join(root,'tests/fixtures/sw083NetworkProbe.mjs')],{cwd:root,windowsHide:true,encoding:'utf8',timeout:30000,env:{...process.env,TEMP:output,TMP:output}});
  fs.writeFileSync(path.join(output,'mandatory-network-gate.txt'),String(probe.stdout??'')+String(probe.stderr??''));
  const line=String(probe.stdout??'').trim().split(/\r?\n/).findLast(s=>s.startsWith('{')),observed=line?JSON.parse(line):undefined;
  assert.ok(observed,'the actual network probe must report evidence');
  assert.equal(observed.result.identity,'RESTRICTED_LOW_INTEGRITY');assert.equal(observed.result.treeTerminated,true);
  assert.equal(observed.connected,false,'NETWORK_AUTHORITY_PRESENT: the current test identity can connect to a synthetic loopback listener. A no-network production profile is not verified.');
  assert.equal(observed.result.passed,true);assert.equal(probe.status,0);
});
