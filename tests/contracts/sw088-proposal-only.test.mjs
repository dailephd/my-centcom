import {test} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import {execFileSync} from 'node:child_process';import {DatabaseSync} from 'node:sqlite';
import {fixture} from '../fixtures/sw088MxcHarness.mjs';
import {CodingWorkflowService} from '../../apps/daemon/dist/runs/codingWorkflowService.js';
import {CodingAuthority} from '../../apps/daemon/dist/projects/codingAuthority.js';
import {createGitEvidence} from '../../apps/daemon/dist/context/gitEvidence.js';
import {findGit} from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import {validateProposal} from '../../apps/daemon/dist/context/changeProposal.js';
import {sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
test('proposal-only terminal snapshot is distinct, immutable, digest-bound, owner-bound and never confers effect authority',async()=>{
 const f=fixture();try{
  const s=f.prepare('');fs.writeFileSync(path.join(s.ws,'calc.js'),'export const add=(a,b)=>a-b;\n');
  const git=(...args)=>execFileSync(findGit(),['-C',s.ws,'-c','core.autocrlf=false',...args],{windowsHide:true,encoding:'utf8'}).trim();
  git('init','-q');git('add','--','package.json','calc.js','calc.test.js');git('-c','core.hooksPath=NUL','-c','commit.gpgsign=false','-c','user.name=test','-c','user.email=test@example.invalid','commit','-qm','synthetic defect');
  const now=new Date().toISOString(),runId='run.proposal',proposalId='prop.'+'A'.repeat(24),source=fs.readFileSync(path.join(s.ws,'calc.js'),'utf8'),head=git('rev-parse','HEAD');
  f.ledger.insertProject('project.proposal',s.ws,now);f.ledger.reserveIntent({runId,principalId:'prin.sw088',requestId:'req.p',idempotencyKey:'idem.p',fingerprint:sha256Hex('synthetic'),projectId:'project.proposal',pluginId:'plugin.scripted',operationId:'op.propose',promptText:'synthetic',states:[{state:'CREATED',reason:'TEST'},{state:'COMPLETED',reason:'TEST'}],nowIso:now});
  const v=validateProposal({summary:'synthetic addition correction',operations:[{op:'modify',path:'calc.js',preimageSha256:sha256Hex(source),content:'export const add=(a,b)=>a+b;\n'}]},{root:s.ws});assert.equal(v.ok,true);
  f.ledger.insertCodingProposal({proposalId,runId,projectId:'project.proposal',principalId:'prin.sw088',digest:v.digest,canonicalJson:v.canonicalJson,effectJson:JSON.stringify(v.effect),baseHead:head,createdAtIso:now});
  const authority=new CodingAuthority({ledger:f.ledger});authority.grant({principalId:'prin.sw088',projectId:'project.proposal',runId,operation:'PROPOSE',lifetimeMs:60000});
  let launches=0;const service=new CodingWorkflowService({ledger:f.ledger,authority,git:createGitEvidence({gitExecutablePath:findGit()}),tests:{run:async()=>{launches++;throw Error('forbidden');},close:async()=>{}},workspacesRoot:f.workspaces,journalsRoot:path.join(f.dir,'journals'),testTempRoot:f.temps});
  const req={principalId:'prin.sw088',proposalId,shownDigest:v.digest};assert.equal(service.finalizeProposal({...req,shownDigest:'b'.repeat(64)}).code,'DIGEST_MISMATCH');
  assert.equal(service.finalizeProposal({...req,principalId:'foreign'}).code,'PROPOSAL_UNKNOWN');
  const sealed=service.finalizeProposal(req);assert.equal(sealed.ok,true);assert.equal(sealed.result.kind,'PROPOSAL_ONLY_UNVERIFIED');assert.match(sealed.result.text,/NOT TESTED; NOT APPLIED/);assert.match(sealed.result.text,new RegExp(sha256Hex(source)));assert.match(sealed.result.text,/-export const add/);
  assert.equal(service.copyResult(req.principalId,proposalId),undefined);assert.equal(service.copyProposal(req.principalId,proposalId).sha256,sealed.result.sha256);assert.equal(service.describeForApproval(req.principalId,proposalId).status,'PROPOSAL_ONLY_UNVERIFIED');
  assert.deepEqual(service.finalizeProposal(req),sealed);assert.equal(service.approve(req).code,'RESULT_SEALED');assert.equal(service.actionReady(req.principalId,proposalId,'apply'),false);
  for(const operation of ['APPLY','TEST','GIT_READ','COMMIT'])assert.equal(f.ledger.findCodingGrants(req.principalId,'project.proposal',runId,operation).length,0);
  assert.equal(launches,0);assert.equal(git('status','--porcelain'),'');assert.equal(git('rev-parse','HEAD'),head);
  const raw=new DatabaseSync(path.join(f.dir,'ledger.db'));try{
    assert.throws(()=>raw.exec("UPDATE coding_results SET text_content='corrupt'"),/IMMUTABLE/);
    raw.exec('DROP TRIGGER coding_results_immutable');raw.exec("UPDATE coding_results SET text_content='simulated disk corruption'");
    assert.equal(service.copyProposal(req.principalId,proposalId),undefined);assert.equal(service.finalizeProposal(req).code,'RESULT_SEALED_OR_CORRUPT');assert.equal(service.approve(req).code,'RESULT_SEALED');
  }finally{raw.close();}
 }finally{await f.close();}
});
