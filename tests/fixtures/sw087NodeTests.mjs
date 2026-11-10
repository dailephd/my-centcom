// Real fixed production profile, independent TAP evaluator, synthetic workspaces.
import fs from 'node:fs';import path from 'node:path';
import {base,slot,launch,close} from './sw087MxcHarness.mjs';
import {parseTapSummary,judgeTestRun} from '../../apps/daemon/dist/runtime/testExecution.js';
const results=[];
try{
 for(const fails of [false,true]){
  const s=slot(fails?'node-tests-fail':'node-tests-pass');fs.writeFileSync(path.join(s.source,'package.json'),'{"type":"module"}');
  fs.writeFileSync(path.join(s.source,'calc.test.js'),`import {test} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';
  test('arithmetic',()=>assert.equal(2+3,${fails?6:5}));test('readonly fixture',()=>assert.equal(fs.readFileSync(new URL('./input.txt',import.meta.url),'utf8'),'authorized'));test('approved output',()=>{fs.writeFileSync(path.join(process.env.SW087_OUTPUT,'test.txt'),'authorized');assert.equal([1,2].length,2);});`);
  fs.writeFileSync(path.join(s.source,'input.txt'),'authorized');
  const run=await(await launch(s,null,{nodeTestProfile:true,timeoutMs:10000})).promise,summary=parseTapSummary(run.stdout),judgment=judgeTestRun({outcome:run.wait.timedOut?'TIMED_OUT':'EXITED',exitCode:run.wait.exitCode,summary,expectedMinTests:3});
  results.push({scenario:fails?'failing-assertion':'passing-assertions',run,summary,judgment});
 }
 const zeroExitWithFailedSummary=judgeTestRun({outcome:'EXITED',exitCode:0,summary:results[1].summary,expectedMinTests:3});
 const accepted=results[0].judgment.passed&&!results[1].judgment.passed&&!zeroExitWithFailedSummary.passed&&results.every(r=>r.summary?.tests===3);
 fs.writeFileSync(path.join(base,'node-tests-results.json'),JSON.stringify({results,zeroExitWithFailedSummary,accepted,productionAttestation:false},null,2));console.log(JSON.stringify({accepted,summaries:results.map(r=>r.summary),zeroExitWithFailedSummary},null,2));if(!accepted)process.exitCode=1;
}finally{close();}
