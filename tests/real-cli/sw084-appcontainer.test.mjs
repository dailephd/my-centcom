// Explicit SW-084 experiment only. Does NOT provision or reuse a production identity.
// Requires the ONE already-created, still-owned authorized profile; never creates another.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
const root=path.resolve(import.meta.dirname,'../..'),base=path.join(root,'.switchyard-dev/cache/sw084');
for(const mode of ['native','node','filesystem','attacks'])test('actual AppContainer '+mode+' must complete its required checks',{timeout:25000},()=>{
 const child=spawnSync(process.execPath,[path.join(root,'tests/fixtures/sw084AppContainerProbe.mjs'),mode],{cwd:root,windowsHide:true,timeout:20000,encoding:'utf8',env:{...process.env,TEMP:base,TMP:base}});
 fs.writeFileSync(path.join(base,'gate-'+mode+'.txt'),String(child.stdout??'')+String(child.stderr??''));
 const line=String(child.stdout??'').trim().split(/\r?\n/).findLast(x=>x.startsWith('{')),r=line?JSON.parse(line):null;
 assert.ok(r,'must produce actual durable launch evidence');
 assert.equal(r.treeTerminated,true,'Job termination must be confirmed independently of assertion success');
 assert.ok(r.frames.some(f=>f.type==='I'&&f.text.includes('packageVerified=1')));
 assert.equal(r.cancelled,false,'cancelled or incomplete assertions are never a security pass');
 assert.equal(r.legitimateOperation,true,'all required assertions must actually finish successfully');
 if(mode==='filesystem'){
  const tap=r.frames.filter(f=>f.type==='O').map(f=>f.text).join('');assert.match(tap,/# tests 13\r?\n/);assert.match(tap,/# pass 13\r?\n/);assert.match(tap,/# fail 0\r?\n/);
 }
 assert.equal(child.status,0);
});
