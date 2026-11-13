import{test}from'node:test';import assert from'node:assert/strict';import fs from'node:fs';import path from'node:path';import{DatabaseSync}from'node:sqlite';
import{scene,buggy,fixed,origin}from'../fixtures/sw093Daemon.mjs';
import{CodingWorkflowService}from'../../apps/daemon/dist/runs/codingWorkflowService.js';import{CodingAuthority}from'../../apps/daemon/dist/projects/codingAuthority.js';import{SimulatedCrash}from'../../apps/daemon/dist/runs/changeApplier.js';
import{SqliteLedger}from'../../apps/daemon/dist/storage/sqliteLedger.js';import{validateProposal}from'../../apps/daemon/dist/context/changeProposal.js';
import * as ledgerSchemas from '../../apps/daemon/dist/storage/sqliteLedger.js';
test('reviewed transaction applies only approved bytes, independently verifies Git, retains both immutable results and cannot replay or confer TEST/COMMIT',()=>{const s=scene();try{
 const req=s.request(),r=s.service.reviewedApply(req);assert.equal(r.ok,true,JSON.stringify(r));assert.equal(r.state,'APPLIED_NOT_TESTED');assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),fixed);assert.equal(s.g('rev-parse','HEAD'),s.head);assert.equal(s.g('diff','--cached'),'');assert.equal(s.service.copyProposal(s.principalId,s.proposalId).text,s.sealed.text);assert.notEqual(r.result.sha256,s.sealed.sha256);assert.equal(r.result.kind,'APPLIED_UNTESTED_RESULT');assert.match(r.result.text,/NOT TESTED/);
 assert.equal(s.service.reviewedApply(req).duplicate,true);assert.equal(s.ledger.readCodingEvents({subjectId:s.proposalId}).filter(e=>e.event==='REVIEWED_APPLY_STARTED').length,1);
 for(const operation of ['TEST','COMMIT'])assert.equal(s.ledger.findCodingGrants(s.principalId,s.projectId,s.runId,operation).length,0);assert.equal(s.executions(),0);assert.equal(s.ledger.verifyCodingChain().ok,true);
 const raw=new DatabaseSync(s.dbFile);assert.throws(()=>raw.exec("UPDATE coding_results SET text_content='changed'"),/IMMUTABLE/);assert.throws(()=>raw.exec('DELETE FROM coding_results'),/IMMUTABLE/);raw.close();
 const restart=new CodingWorkflowService({...s.deps,authority:new CodingAuthority({ledger:s.ledger})});restart.recoverReviewedPatches();assert.equal(restart.copyAppliedResult(s.principalId,s.proposalId).text,r.result.text);assert.equal(restart.reviewedApply(req).duplicate,true);
}finally{s.ledger.close();}});
for(const mode of ['missing approval','forged approval','project','principal','origin','digest','HEAD','preimage','unrelated file','staged file','expired review','restart review'])test('reviewed application refuses '+mode+' before writing',()=>{let clock=Date.now();const s=scene({now:()=>clock});try{const req=s.request();
 if(mode==='missing approval')req.challenge='';if(mode==='forged approval')req.challenge='0'.repeat(64);if(mode==='project')req.projectId='project.foreign';if(mode==='principal')req.principalId='prin.foreign';if(mode==='origin')req.origin='chrome-extension://'+'b'.repeat(32);if(mode==='digest')req.digest='0'.repeat(64);
 if(mode==='HEAD')s.g('-c','user.name=t','-c','user.email=t@localhost.invalid','commit','--allow-empty','-qm','moved');if(mode==='preimage')fs.writeFileSync(path.join(s.root,'shipping.mjs'),'changed\n');if(mode==='unrelated file')fs.writeFileSync(path.join(s.root,'other.txt'),'other');if(mode==='staged file'){fs.writeFileSync(path.join(s.root,'README.md'),'changed');s.g('add','--','README.md');}if(mode==='expired review')clock+=300001;
 const before=fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8');const service=mode==='restart review'?new CodingWorkflowService({...s.deps,authority:new CodingAuthority({ledger:s.ledger,now:()=>clock})}):s.service;
 assert.equal(service.reviewedApply(req).ok,false);assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),before);assert.equal(service.copyAppliedResult(s.principalId,s.proposalId),undefined);assert.equal(s.executions(),0);
}finally{s.ledger.close();}});
for(const mode of ['revoked APPLY','revoked GIT_READ','expired grants'])test('independent '+mode+' denies before mutation',()=>{let clock=Date.now();const s=scene({now:()=>clock});try{const req=s.request(),grant=s.authority.grant.bind(s.authority);s.authority.grant=i=>{const r=grant(i);if(r.ok&&((mode==='revoked APPLY'&&i.operation==='APPLY')||(mode==='revoked GIT_READ'&&i.operation==='GIT_READ')))s.authority.revoke(r.grantId);if(mode==='expired grants'&&i.operation==='GIT_READ')clock+=61000;return r;};assert.equal(s.service.reviewedApply(req).ok,false);assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),buggy);assert.equal(s.service.copyAppliedResult(s.principalId,s.proposalId),undefined);}finally{s.ledger.close();}});
for(const stage of ['AFTER_START','AFTER_OP'])test('interrupted '+stage+' remains unresolved and recovery never redispatches',()=>{const s=scene();try{const req=s.request();assert.throws(()=>s.service.reviewedApply({...req,faults:{before:(at)=>{if(at===stage)throw new SimulatedCrash(at);}}}),/SIMULATED_CRASH/);assert.equal(s.service.reviewedApply(req).code,'APPLICATION_UNRESOLVED');const restarted=new CodingWorkflowService({...s.deps,authority:new CodingAuthority({ledger:s.ledger})});restarted.recoverReviewedPatches();assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),buggy);assert.equal(restarted.reviewedApply(req).ok,false);assert.equal(restarted.copyAppliedResult(s.principalId,s.proposalId),undefined);}finally{s.ledger.close();}});
test('cancel before mutation is durable; reservation without journal becomes explicit unresolved after restart',()=>{for(const unresolved of [false,true]){const s=scene();try{const req=s.request();if(unresolved){s.ledger.reserveCodingAction(s.proposalId,'reviewed_apply',s.digest,new Date().toISOString());s.service.recoverReviewedPatches();assert.equal(s.service.reviewedApply(req).ok,false);}else{assert.equal(s.service.reviewedApply({...req,action:'cancel'}).state,'CANCELLED');assert.equal(s.service.reviewedApply(req).state,'CANCELLED');}assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),buggy);}finally{s.ledger.close();}}});
test('safe Git refuses executable local filters and never accepts staged output as reviewed evidence',()=>{const s=scene();try{const req=s.request();s.g('config','filter.evil.clean','cmd.exe /c exit 99');assert.equal(s.git.statusOf(s.root).ok,false);assert.equal(s.service.reviewedApply(req).ok,false);s.g('config','--remove-section','filter.evil');assert.equal(s.service.reviewedApply(s.request()).ok,true);s.g('add','--','shipping.mjs');assert.equal(s.git.observe(s.root,s.head,JSON.parse(s.ledger.getCodingProposal(s.proposalId).canonicalJson)).evidence.match,false);}finally{s.ledger.close();}});
test('tampered proposal, prohibited destinations and missing independent Git grant cannot write',()=>{const s=scene();try{const req=s.request();for(const file of ['../other.mjs','.git/config','C:/outside.mjs','shipping.mjs:stream','NUL.mjs'])assert.equal(validateProposal({summary:'hostile',operations:[{op:'create',path:file,content:'hostile'}]},{root:s.root}).ok,false,file);
 const grant=s.authority.grant.bind(s.authority);s.authority.grant=i=>i.operation==='GIT_READ'?{ok:true,grantId:'not-a-grant',expiresAt:new Date(Date.now()+60000).toISOString()}:grant(i);assert.equal(s.service.reviewedApply(req).ok,false);assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),buggy);
}finally{s.ledger.close();}const t=scene();try{const req=t.request(),db=new DatabaseSync(t.dbFile);db.exec('DROP TRIGGER coding_proposals_immutable');db.prepare('UPDATE coding_proposals SET canonical_json=?').run('{"summary":"altered","operations":[]}');db.close();assert.equal(t.service.reviewedApply(req).ok,false);assert.equal(fs.readFileSync(path.join(t.root,'shipping.mjs'),'utf8'),buggy);}finally{t.ledger.close();}});
test('a Git failure after application has no successful delivery, and rollback never overwrites an independent edit',()=>{for(const independentEdit of [false,true]){const s=scene();try{const req=s.request();if(!independentEdit){s.git={...s.git,observe:()=>({ok:false,code:'GIT_FAILED'})};s.deps.git=s.git;const service=new CodingWorkflowService(s.deps);req.challenge=service.reviewedPatchView(s.principalId,origin,s.proposalId).challenge;assert.equal(service.reviewedApply(req).ok,false);assert.equal(service.copyAppliedResult(s.principalId,s.proposalId),undefined);}else{assert.throws(()=>s.service.reviewedApply({...req,faults:{before:at=>{if(at==='AFTER_OP')throw new SimulatedCrash(at);}}}));fs.writeFileSync(path.join(s.root,'shipping.mjs'),'independent edit\n');s.service.recoverReviewedPatches();assert.equal(s.service.reviewedApply(req).ok,false);assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),'independent edit\n');assert.equal(s.service.reviewedPatchView(s.principalId,origin,s.proposalId).state,'ROLLBACK_INCOMPLETE');}}finally{s.ledger.close();}}});
test('SW101 persistence failure records safe operation evidence, preserves immutable proposal and cannot replay APPLY after restart',()=>{const s=scene();try{
 const req=s.request();let writes=0;const r=s.service.reviewedApply({...req,faults:{before:at=>{if(at==='JOURNAL_OPEN')writes++;if(writes===4&&at==='JOURNAL_REPLACE')throw Object.assign(new Error('controlled failure'),{code:'EIO',syscall:'rename'});}}});
 assert.equal(r.ok,false);assert.equal(r.state,'ROLLED_BACK');assert.equal(fs.readFileSync(path.join(s.root,'shipping.mjs'),'utf8'),buggy);
 const failure=s.ledger.readCodingEvents({subjectId:s.proposalId}).find(e=>e.event==='REVIEWED_APPLY_FAILED');const detail=JSON.parse(failure.detailJson),io=JSON.parse(detail.ioFailure);assert.equal(io.stage,'REPLACE');assert.equal(io.code,'EIO');assert.match(io.targetSha256,/^[a-f0-9]{64}$/);assert.equal(failure.detailJson.includes(s.root),false);
 assert.equal(s.service.copyAppliedResult(s.principalId,s.proposalId),undefined);assert.deepEqual(s.service.copyProposal(s.principalId,s.proposalId),s.sealed);
 const restarted=new CodingWorkflowService({...s.deps,authority:new CodingAuthority({ledger:s.ledger})});restarted.recoverReviewedPatches();assert.equal(restarted.reviewedApply(req).ok,false);
 assert.equal(s.ledger.readCodingEvents({subjectId:s.proposalId}).filter(e=>e.event==='REVIEWED_APPLY_STARTED').length,1);assert.equal(s.ledger.verifyCodingChain().ok,true);assert.equal(s.executions(),0);
}finally{s.ledger.close();}});
test('v11 to current migration preserves original sealed bytes and immutable constraints while adding the independent result kind',()=>{
 const s=scene(),before=s.sealed;s.ledger.close();
 const historical=s.dbFile+'.v11.db',raw=new DatabaseSync(historical);
 const quote=value=>'"'+value.replaceAll('"','""')+'"';
 try{
  // Build the historical schema itself, then copy only its columns from the
  // populated scenario. Relabeling a current database leaves later artefacts.
  raw.exec('PRAGMA foreign_keys=OFF');
  raw.exec(ledgerSchemas.SCHEMA_V1_SQL);
  for(let version=2;version<=11;version++)raw.exec(ledgerSchemas[`MIGRATION_V${version}_SQL`]);
  raw.prepare('ATTACH DATABASE ? AS fixture_current').run(s.dbFile);
  raw.exec('BEGIN IMMEDIATE');
  try{
   const tables=raw.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();
   for(const {name} of tables){
    const columns=raw.prepare(`PRAGMA table_info(${quote(name)})`).all().map(c=>quote(c.name)).join(',');
    raw.exec(`INSERT INTO ${quote(name)}(${columns}) SELECT ${columns} FROM fixture_current.${quote(name)}`);
   }
   assert.equal(raw.prepare('PRAGMA foreign_key_check').all().length,0);
   raw.exec('PRAGMA user_version=11; COMMIT');
  }catch(error){raw.exec('ROLLBACK');throw error;}
 }finally{raw.close();}
 const migrated=new SqliteLedger(historical);
 try{
  assert.deepEqual(migrated.getCodingResultForPrincipal(s.principalId,s.proposalId,'PROPOSAL_ONLY_UNVERIFIED'),before);
  assert.equal(migrated.insertCodingResult({resultId:'cres.'+'b'.repeat(24),runId:s.runId,principalId:s.principalId,proposalId:s.proposalId,kind:'APPLIED_UNTESTED_RESULT',text:'APPLIED — NOT TESTED — NOT COMMITTED\n',createdAtIso:new Date().toISOString()}).kind,'APPLIED_UNTESTED_RESULT');
  assert.deepEqual(migrated.getCodingResultForPrincipal(s.principalId,s.proposalId,'PROPOSAL_ONLY_UNVERIFIED'),before);
 }finally{migrated.close();}
});
