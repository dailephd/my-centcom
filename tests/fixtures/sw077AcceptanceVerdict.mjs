import assert from 'node:assert/strict';

/**
 * SW-077 shared MCP acceptance evaluator (test-tree helper, no product behaviour). The SAME function judges the one real-model run (tests/real-cli/sw067-codex-acceptance.test.mjs) and the offline
 * scripted/provider-rejection fixtures (tests/real-cli/sw077-*.test.mjs), so the harness itself is proven before a model invocation is spent on it.
 *
 * Ten verdicts, each an independent recorded check (a failure never stops the others; evidence is written first by the recorder):
 *  1 process launch and exit        2 model response           3 tool discovery            4 MCP tool invocation      5 verified authorized repository read (MCP audit TOOL_PROVEN + verdict PROVEN)
 *  6 answer correctness             7 immutable result         8 independent Git (a,b)     9 raw result fidelity      10 invocation count
 * plus a separate PROVIDER verdict (accepted / rejected / not observed) that is never mixed into the process verdict, no-forbidden-tool-item, no leftover process, and classification.
 * `facts.snapshot` / `facts.copyResult` are optional: a harness that has no return flow (composition-level fixtures) leaves them out and checks 7 and 9 are recorded as NOT_APPLICABLE (never PASS).
 */
export function providerVerdict(classification) {
  if (!classification) return 'NOT_OBSERVED';
  if (classification.category === 'PROVIDER_REJECTION') return 'REJECTED';
  if (classification.category === null) return 'ACCEPTED_OR_NOT_REJECTED';
  return 'NOT_DETERMINED_PROCESS_FAILURE:' + classification.category;
}

export async function evaluateMcpAcceptance(rec, f) {
  const { out, verdict, audit, stdoutText } = f;
  rec.dimension('providerVerdict', providerVerdict(f.classification));
  rec.dimension('processVerdict', verdict?.process ?? 'NOT_OBSERVED');
  rec.dimension('modelRequestedSlugs', f.requestedModels ?? null);
  await rec.check('1_process_launch_and_exit', () => { assert.ok(out, 'no outcome row'); assert.equal(out.process_outcome, 'EXITED'); assert.equal(out.exit_code, 0); assert.equal(out.tree_terminated, 1); assert.equal(out.child_token_verified, 1); assert.ok(out.duration_ms < 120000, 'duration ' + out.duration_ms); assert.equal(out.stdin_status, 'DELIVERED_EOF'); if (f.promptBytes !== undefined) assert.equal(out.stdin_bytes_written, f.promptBytes); });
  await rec.check('2_model_response', () => { assert.equal(verdict?.model, 'COMPLETED'); });
  await rec.check('3_tool_discovery', () => { assert.match(stdoutText, /tool_search|read_project_text|centcom_project/, 'no sign of tool discovery or MCP use in the stream'); });
  await rec.check('4_mcp_tool_invocation', () => { assert.match(stdoutText, /read_project_text/); assert.ok((audit?.allowedReads ?? 0) + (audit?.refusals ?? 0) >= 1, 'no MCP call reached the adapter'); });
  await rec.check('5_verified_authorized_repository_read', () => { assert.equal(audit?.verdict, 'TOOL_PROVEN', JSON.stringify(audit)); assert.equal(audit.chainIntact, true); assert.ok(audit.allowedReads >= 1); assert.equal(verdict?.repositoryInspection, 'PROVEN', JSON.stringify(verdict)); });
  await rec.check('6_answer_correctness', () => { assert.equal(verdict?.answer, 'CORRECT'); assert.ok(f.answerCorrect, 'answer does not contain item, quantity and token'); });
  if (f.snapshot !== undefined || f.copyResult !== undefined) {
    await rec.check('7_immutable_result_persistence', () => { assert.ok(f.snapshot, 'no return snapshot'); assert.equal(f.snapshot.text_content, out?.final_message); assert.equal(f.snapshot.text_sha256, f.sha(out?.final_message ?? '')); });
    await rec.check('9_raw_result_fidelity_copy_result', async () => { await f.copyResult(); }, { dependsOn: ['7_immutable_result_persistence'] });
  } else {
    rec.dimension('7_immutable_result_persistence', 'NOT_APPLICABLE_NO_RETURN_FLOW'); rec.dimension('9_raw_result_fidelity_copy_result', 'NOT_APPLICABLE_NO_RETURN_FLOW');
  }
  await rec.check('8a_git_independent_unchanged', () => { assert.equal(f.gitHead, f.scratchHead); assert.equal(f.gitStatus, ''); });
  if (f.gobs !== undefined) await rec.check('8b_git_ledger_observations_before_after', () => { assert.deepEqual(f.gobs.map((o) => [o.phase, o.status, o.head_commit, o.clean]), [['AFTER', 'OBSERVED', f.scratchHead, 1], ['BEFORE', 'OBSERVED', f.scratchHead, 1]]); });
  await rec.check('10_invocation_count', () => { assert.equal(f.launchesDelta, 1, 'run_launches delta ' + f.launchesDelta); if (f.dupSameRun !== undefined) assert.equal(f.dupSameRun, true, 'a duplicate Run click is the same run'); if (f.requestedModels) assert.equal(f.requestedModels.filter((m) => m !== null).length >= 1, true); });
  await rec.check('no_shell_patch_or_image_tool_item_in_stream', () => { assert.ok(!/"command_execution"|"file_change"|apply_patch|view_image|exec_command/.test(stdoutText), 'a disallowed tool item appeared'); });
  if (f.leftProcesses !== undefined) await rec.check('no_staged_codex_process_left', () => { assert.equal(f.leftProcesses, 0, 'a staged codex process is still running'); });
  await rec.check('process_classification_is_success', () => { assert.ok(f.classification && f.classification.category === null, JSON.stringify(f.classification)); });
}
