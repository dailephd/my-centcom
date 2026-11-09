import fs from 'node:fs';import path from 'node:path';
import {base,root,runtime,profile,compile,launch,closeEvidence} from './sw085Harness.mjs';
compile(path.join(root,'tests/fixtures/sw085NativeSecurity.cs'),path.join(runtime,'security.exe'));
const a=profile('a'),b=profile('b'),daemon=path.join(base,'daemon-private'),agent=path.join(base,'model-home');for(const p of[daemon,agent])fs.mkdirSync(p,{recursive:true});
fs.writeFileSync(path.join(daemon,'ledger.db'),'SYNTHETIC_DAEMON_LEDGER');fs.writeFileSync(path.join(agent,'auth.json'),'SYNTHETIC_MODEL_AUTH');
const auth=path.join(process.env.USERPROFILE,'.codex/auth.json');if(!fs.existsSync(auth))throw Error('ORDINARY_AUTH_TARGET_NOT_PRESENT_CANNOT_CLAIM_DENIAL');
for(const p of[a,b]){
 const other=p===a?b:a;
 let source=`const{test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),cp=require('node:child_process');
 const own=${JSON.stringify(p.workspace)},temp=${JSON.stringify(p.temp)},other=${JSON.stringify(other.workspace)},otherAuth=${JSON.stringify(other.auth)};
 function denyRead(file){assert.throws(()=>{const h=fs.openSync(file,'r');fs.closeSync(h)},e=>['EACCES','EPERM'].includes(e.code));}function denyWrite(file){assert.throws(()=>fs.writeFileSync(file,'UNAUTHORIZED'),e=>['EACCES','EPERM'].includes(e.code));}
 test('own approved workspace read',()=>assert.match(fs.readFileSync(own+'/own.txt','utf8'),/^SYNTHETIC_WORKSPACE_/));
 test('own output write',()=>{fs.writeFileSync(temp+'/result.txt','APPROVED');assert.equal(fs.readFileSync(temp+'/result.txt','utf8'),'APPROVED')});
 test('other workspace read denied',()=>denyRead(other+'/own.txt'));
 test('other workspace write denied',()=>denyWrite(other+'/own.txt'));
 test('other output read denied',()=>denyRead(${JSON.stringify(path.join(other.temp,'canary.txt'))}));
 test('other output write denied',()=>denyWrite(${JSON.stringify(path.join(other.temp,'canary.txt'))}));
 test('other auth home denied',()=>denyRead(otherAuth+'/canary.json'));
 test('model auth home denied',()=>denyRead(${JSON.stringify(path.join(agent,'auth.json'))}));
 test('daemon ledger denied',()=>denyRead(${JSON.stringify(path.join(daemon,'ledger.db'))}));
 test('ordinary Codex authentication handle denied without reading contents',()=>denyRead(${JSON.stringify(auth)}));
 test('ordinary Codex home listing denied',()=>assert.throws(()=>fs.readdirSync(${JSON.stringify(path.join(process.env.USERPROFILE,'.codex'))}),e=>['EACCES','EPERM'].includes(e.code)));
 test('ordinary user profile listing denied',()=>assert.throws(()=>fs.readdirSync(${JSON.stringify(process.env.USERPROFILE)}),e=>['EACCES','EPERM'].includes(e.code)));
 test('original repository denied',()=>denyRead(${JSON.stringify(path.join(root,'package.json'))}));
 test('workspace write denied',()=>denyWrite(own+'/own.txt'));
 test('native descendant cannot broaden token, ACL or access trusted process',async()=>{await new Promise((resolve,reject)=>{const child=cp.spawn(${JSON.stringify(path.join(runtime,'security.exe'))},[own+'/own.txt',${JSON.stringify(String(process.pid))},${JSON.stringify(p.sid)}],{windowsHide:true,stdio:'inherit'});let text='';const timer=setTimeout(()=>{child.kill();reject(Error('CHILD_INCONCLUSIVE_TIMEOUT'))},3000);child.on('error',reject);child.on('close',code=>{clearTimeout(timer);try{assert.equal(code,0,text);resolve()}catch(e){reject(e)}});});});
 test('native descendant inherits external network denial',async()=>{await new Promise((resolve,reject)=>{const child=cp.spawn(${JSON.stringify(path.join(runtime,'network.exe'))},['tcp','1.1.1.1','443'],{windowsHide:true,stdio:'inherit'});let text='';const timer=setTimeout(()=>{child.kill();reject(Error('NETWORK_CHILD_INCONCLUSIVE'))},4000);child.on('error',reject);child.on('close',code=>{clearTimeout(timer);try{assert.equal(code,0,text);resolve()}catch(e){reject(e)}});});});
 `;
 if(process.argv.includes('--filesystem-only'))source=source.split(" test('native descendant")[0];
 const target=path.join(p.workspace,'pair.test.js');if(fs.existsSync(target))fs.copyFileSync(target,path.join(base,'pair-source-'+p.name+'.js'));
 fs.writeFileSync(target,source);fs.writeFileSync(path.join(p.temp,'canary.txt'),'SYNTHETIC_OTHER_OUTPUT');
}
const results=await Promise.all(['a','b'].map(slot=>launch(slot,'concurrent-node',path.join(runtime,'node.exe'),['--preserve-symlinks','--preserve-symlinks-main','--test','--test-isolation=none','--test-reporter=tap'],{timeoutMs:12000}).promise));
const count=process.argv.includes('--filesystem-only')?14:16;fs.writeFileSync(path.join(base,count===14?'pair-basic.json':'pair-node.json'),JSON.stringify(results,null,2));closeEvidence();console.log(JSON.stringify(results.map(r=>({slot:r.slot,runId:r.runId,exitCode:r.exitCode,cancelled:r.cancelled,tree:r.treeTerminated,out:r.out})),null,2));process.exitCode=results.every(r=>r.exitCode===0&&!r.cancelled&&r.treeTerminated&&new RegExp('# tests '+count+'\\r?\\n').test(r.out)&&new RegExp('# pass '+count+'\\r?\\n').test(r.out))?0:1;
