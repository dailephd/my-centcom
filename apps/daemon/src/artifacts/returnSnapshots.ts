import { createHash } from 'node:crypto';
import { RETURN_TEXT_MAX_UTF8_BYTES } from '@my-centcom/contracts';
import type { ReturnDecision, RunEvidence } from '../storage/sqliteLedger.js';

/**
 * C08 (B05) return-snapshot policy. Pure: it reads committed run evidence and answers whether one run's reported final message may become an
 * immutable return snapshot. It performs no I/O, executes nothing, and never reads a path. Storage and immutability belong to C09
 * (SqliteLedger.prepareReturnSnapshot); transport belongs to C02. The text is the AGENT'S REPORTED final message: untrusted prose.
 */

export const RETURN_TEXT_MAX_BYTES = RETURN_TEXT_MAX_UTF8_BYTES;

/** Deterministic id: the same run and the same bytes always yield the same id; different bytes yield a different id. */
export function returnIdFor(runId: string, sha256: string): string {
  return `ret.${createHash('sha256').update(`${runId}\n${sha256}`, 'utf8').digest('hex').slice(0, 32)}`;
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** Refusal codes are fixed strings. They never contain output text. */
export function decideReturnSnapshot(runId: string, lifecycleState: string, evidence: RunEvidence): ReturnDecision {
  if (lifecycleState !== 'COMPLETED') return { kind: 'REFUSE', code: 'RUN_NOT_COMPLETED' };
  const o = evidence.outcome;
  // COMPLETED alone is not enough: the same strict facts the executor required to call a run COMPLETED must still hold in the committed outcome.
  if (!evidence.launch || !o || !o.processLaunched || o.processOutcome !== 'EXITED' || o.exitCode !== 0 || o.treeTerminated !== true || !o.childTokenVerified || o.cancellationRacing) {
    return { kind: 'REFUSE', code: 'RUN_NOT_CLEAN_COMPLETION' };
  }
  const text = o.finalMessage;
  if (text === null || text.trim().length === 0) return { kind: 'REFUSE', code: 'NO_FINAL_TEXT' };
  // The parser bounds the message at 8192 characters and records `truncated` only on the output event: a truncated message is never returnable.
  const last = [...evidence.outputEvents].reverse().find((e) => e.eventKind === 'agent_message');
  if (!last) return { kind: 'REFUSE', code: 'FINAL_TEXT_UNVERIFIED' };
  if (last.payload.truncated !== false) return { kind: 'REFUSE', code: 'FINAL_TEXT_TRUNCATED' };
  if (last.payload.text !== text) return { kind: 'REFUSE', code: 'FINAL_TEXT_INCONSISTENT' };
  if (text.includes('\u0000') || LONE_SURROGATE.test(text)) return { kind: 'REFUSE', code: 'FINAL_TEXT_INVALID' };
  if (Buffer.byteLength(text, 'utf8') > RETURN_TEXT_MAX_BYTES) return { kind: 'REFUSE', code: 'FINAL_TEXT_TOO_LARGE' };
  const sha = createHash('sha256').update(text, 'utf8').digest('hex');
  return { kind: 'SNAPSHOT', text, returnId: returnIdFor(runId, sha) };
}

/** Finite CLI JSON is immutable evidence, not an agent's claim of task correctness. */
export function decideFiniteCliSnapshot(runId:string,state:string,e:RunEvidence):ReturnDecision {
  const o=e.outcome,l=e.launch;
  if(state!=='COMPLETED'||!l||l.executionProfile!=='TRUSTED_INSTALLED_CLI_CALLER'||l.executionIdentity!=='CALLER_TOKEN'||!l.consentBindingJson||!o||o.processOutcome!=='EXITED'||o.exitCode!==0||!o.processLaunched||o.treeTerminated!==true||o.observedExecutionIdentity!=='CALLER_TOKEN'||!o.callerTokenVerified||o.childTokenVerified||o.outputValidated!==true||o.effectsUncertain===true||o.cancellationRacing)return {kind:'REFUSE',code:'CLI_COMPLETION_UNVERIFIED'};
  const chunks=e.outputEvents.filter(v=>v.eventKind==='stdout_chunk');
  if(!chunks.length||chunks.some(v=>typeof v.payload.text!=='string'||v.payload.truncated!==false))return {kind:'REFUSE',code:'CLI_OUTPUT_UNVERIFIED'};
  const text=chunks.map(v=>v.payload.text).join('');
  if(Buffer.byteLength(text)>65536||text.includes('\0')||LONE_SURROGATE.test(text))return {kind:'REFUSE',code:'CLI_OUTPUT_INVALID'};
  try{const parsed:unknown=JSON.parse(text);if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw new Error();}catch{return {kind:'REFUSE',code:'CLI_OUTPUT_INVALID'};}
  return {kind:'SNAPSHOT',text,returnId:returnIdFor(runId,createHash('sha256').update(text).digest('hex'))};
}
