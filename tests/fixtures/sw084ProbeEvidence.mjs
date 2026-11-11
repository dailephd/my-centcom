// Shared by live diagnostic completion and explicit recovery of retained SW-084 probes.
// No process creation and no production attestation. Never replays an effect.
export function finishProbeLedger(ledger,result,nowIso=new Date().toISOString()) {
 const state=result.cancelled?'CANCELLED':result.legitimateOperation?'COMPLETED':'FAILED';
 return ledger.applyDecision('prin.t',result.runId,undefined,nowIso,()=>({kind:'APPLY',states:[{state,reason:'SW084_DIAGNOSTIC_'+state}]}));
}
