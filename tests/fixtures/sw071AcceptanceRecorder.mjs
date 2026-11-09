import fs from 'node:fs';
import path from 'node:path';
import { redactText } from '../../apps/daemon/dist/runtime/evidenceRedaction.js';
import { EVIDENCE_LIMITS } from '../../packages/contracts/dist/index.js';

/**
 * SW-071 acceptance evidence recorder (test-tree helper for the opt-in real-CLI acceptance; it owns no product behaviour).
 *
 * The SW-070 defect: the acceptance test stopped at the first failed assertion and its teardown then deleted the data root, so the immutable result, the ledger and the
 * independent checks that had not run yet were lost. The rules here make that impossible:
 *  - every check runs; a failure is RECORDED and never stops the others, except a check that declares a genuine dependency (reported as SKIPPED_DEPENDENCY, not as a pass);
 *  - the verdict file is written (atomically) BEFORE the final assertion throws, so a failing run always leaves it behind;
 *  - evidence lives under <root>/.switchyard-dev/cache/sw071/acceptance/<label>/ and is never removed by acceptance; scratch (repo, data root) of a run that reached the model
 *    is retained, and cleanup refuses while the run is in progress, before a verdict exists, and without the explicit confirmation token;
 *  - only expired evidence (EVIDENCE_LIMITS.retentionDays, 30) can ever be purged, and only by the dedicated purge call;
 *  - recorded text is redacted and bounded; prompts, model answers and credentials never enter the verdict.
 */

export const CLEANUP_CONFIRMATION = 'DELETE-SCRATCH-ONLY';
const LABEL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_DETAIL = 300;

export const evidenceBase = (root) => path.join(root, '.switchyard-dev', 'cache', 'sw071', 'acceptance');

function atomicWrite(file, text) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
}

export function createAcceptanceRecorder({ root, label, now = () => new Date() }) {
  if (!LABEL.test(label)) throw new Error('invalid acceptance label');
  const dir = path.join(evidenceBase(root), label);
  fs.mkdirSync(dir, { recursive: true });
  const checks = [];
  const dimensions = {};
  const artifacts = {};
  const scratch = new Set();
  const inProgress = path.join(dir, 'IN_PROGRESS');
  atomicWrite(inProgress, `${now().toISOString()}\n`);
  let finished = false;

  const safe = (v) => redactText(String(v ?? ''), { max: MAX_DETAIL }).text;
  const failedNames = () => checks.filter((c) => c.status === 'FAIL').map((c) => c.name);
  const flush = (complete) => {
    const verdict = {
      schemaVersion: 1, label, writtenAt: now().toISOString(), complete,
      checks, dimensions, artifacts,
      summary: { pass: checks.filter((c) => c.status === 'PASS').length, fail: failedNames().length, skipped: checks.filter((c) => c.status === 'SKIPPED_DEPENDENCY').length },
    };
    atomicWrite(path.join(dir, 'verdict.json'), JSON.stringify(verdict, null, 2));
    return verdict;
  };

  return {
    dir,
    /** Records a scratch location (repo, data root) that cleanup may later remove. It is only recorded, never deleted here. */
    trackScratch(p) { scratch.add(path.resolve(p)); atomicWrite(path.join(dir, 'scratch.json'), JSON.stringify([...scratch], null, 2)); },
    dimension(name, value) { dimensions[name] = value; flush(false); },
    /** Copies a JSON-serializable, already-redacted artifact into the evidence directory immediately. */
    artifact(name, value) {
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) throw new Error('invalid artifact name');
      atomicWrite(path.join(dir, name), typeof value === 'string' ? value : JSON.stringify(value, null, 2));
      artifacts[name] = true;
      flush(false);
    },
    /** Runs one check. NEVER throws. `dependsOn` lists checks that must have PASSED for this one to be meaningful. */
    async check(name, fn, { dependsOn = [] } = {}) {
      if (finished) throw new Error('recorder already finished');
      const unmet = dependsOn.filter((d) => checks.find((c) => c.name === d)?.status !== 'PASS');
      if (unmet.length) { checks.push({ name, status: 'SKIPPED_DEPENDENCY', detail: `needs: ${unmet.join(', ')}` }); flush(false); return false; }
      try {
        const r = await fn();
        checks.push({ name, status: 'PASS', ...(r !== undefined && r !== true ? { detail: safe(typeof r === 'string' ? r : JSON.stringify(r)) } : {}) });
        flush(false);
        return true;
      } catch (e) {
        checks.push({ name, status: 'FAIL', detail: safe(e && e.message) });
        flush(false);
        return false;
      }
    },
    /** Writes the final verdict and clears the in-progress marker. Evidence is already on disk by now. */
    finish() {
      finished = true;
      const v = flush(true);
      fs.rmSync(inProgress, { force: true });
      return v;
    },
    /** The ONLY place a failure surfaces: after every check ran and the verdict is durable. */
    assertAll() {
      if (!finished) this.finish();
      const bad = failedNames();
      if (bad.length) throw new Error(`acceptance failed: ${bad.join(', ')} (evidence kept in ${path.relative(root, dir)})`);
    },
    failed: failedNames,
  };
}

/**
 * Removes the DISPOSABLE SCRATCH of a finished run (repository, data root) listed in scratch.json. It cannot remove evidence: the evidence directory is never a target, and it
 * refuses unless the run is finished, a verdict exists, the confirmation token is given, and acceptance is not running (SW067_MODEL=1).
 */
export function cleanupScratch({ root, label, confirm, env = process.env }) {
  if (!LABEL.test(label)) return { ok: false, reason: 'INVALID_LABEL' };
  if (confirm !== CLEANUP_CONFIRMATION) return { ok: false, reason: 'CONFIRMATION_REQUIRED' };
  if (env.SW067_MODEL === '1') return { ok: false, reason: 'ACCEPTANCE_RUNNING' };
  const dir = path.join(evidenceBase(root), label);
  if (!fs.existsSync(dir)) return { ok: false, reason: 'NO_SUCH_RUN' };
  if (fs.existsSync(path.join(dir, 'IN_PROGRESS'))) return { ok: false, reason: 'RUN_IN_PROGRESS' };
  if (!fs.existsSync(path.join(dir, 'verdict.json'))) return { ok: false, reason: 'NO_VERDICT' };
  let list;
  try { list = JSON.parse(fs.readFileSync(path.join(dir, 'scratch.json'), 'utf8')); } catch { return { ok: true, removed: [], refused: [] }; }
  const base = path.resolve(root);
  const removed = [], refused = [];
  for (const p of list) {
    const abs = path.resolve(p);
    const inside = abs.toLowerCase().startsWith((base + path.sep).toLowerCase());
    const protectedPath = abs.toLowerCase().startsWith((dir + path.sep).toLowerCase()) || abs.toLowerCase() === dir.toLowerCase() || abs.toLowerCase() === base.toLowerCase();
    if (!inside || protectedPath) { refused.push(abs); continue; }
    fs.rmSync(abs, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
    removed.push(abs);
  }
  atomicWrite(path.join(dir, 'cleanup.json'), JSON.stringify({ at: new Date().toISOString(), removed, refused }, null, 2));
  return { ok: true, removed, refused };
}

/**
 * SW-072 MODEL-RUN GATE. A model-backed repository-inspection run is allowed only when BOTH hold: (1) the recorded readiness says toolPolicy = VERIFIED, and (2) the Codex 0.167.0 policy
 * model predicts that the reviewed argv does NOT forbid a rule-unmatched command. A hand-edited readiness file therefore cannot enable a run that the reviewed argv still predicts to refuse.
 */
export function modelRunGate({ readiness, argv, predict, canStartInnerSandbox, outerTokenRestricted = true }) {
  const reasons = [];
  if (readiness?.toolPolicy !== 'VERIFIED') reasons.push(`readiness is ${readiness?.toolPolicy ?? 'missing'}, not VERIFIED`);
  const predicted = predict(argv);
  if (predicted === 'forbidden') reasons.push('the reviewed argv is predicted to FORBID an unmatched read command (Windows sandbox disabled + managed restricted filesystem + approval never)');
  // SW-073: an argv that asks for an inner Windows sandbox must be able to START under the outer identity (a restricted token cannot host Codex's WRITE_RESTRICTED inner token).
  const level = (() => { for (let k = 0; k < argv.length - 1; k += 1) { if (argv[k] !== '-c') continue; const m = /^windows\.sandbox\s*=\s*"?(unelevated|elevated|disabled)"?$/.exec(argv[k + 1]); if (m) return m[1]; } return 'disabled'; })();
  if (canStartInnerSandbox) { const c = canStartInnerSandbox({ sandboxLevel: level, outerTokenRestricted }); if (!c.canStart) reasons.push('the inner sandbox cannot start: ' + c.reason); }
  return { allowed: reasons.length === 0, predicted, reasons };
}

/**
 * SW-074 MCP-PATH MODEL-RUN GATE. The repository is inspected through the my-centcom project-read MCP tools (the Codex shell stays refused), so the SW-072 shell-policy gate is not the
 * relevant question. A model-backed inspection run is allowed only when ALL hold: (1) the recorded readiness says the MCP path was exercised against the REAL Codex dispatch with a
 * scripted (non-model) endpoint under the restricted identity AND the refusal/shell-blocked cases held; (2) the reviewed argv registers exactly the reviewed MCP server and nothing that
 * widens authority (no danger flags, no sandbox/approval/rule override, no extra servers); (3) the acceptance verdict will be computed from the audit (mcp input), not from answer text.
 * It never claims that a real model will call the tool: that is exactly what the one authorized run would establish.
 */
export function mcpModelRunGate({ readiness, argv }) {
  const reasons = [];
  if (readiness?.mcpProjectRead !== 'RUNTIME_VERIFIED_SCRIPTED') reasons.push('MCP runtime readiness is ' + (readiness?.mcpProjectRead ?? 'missing') + ', not RUNTIME_VERIFIED_SCRIPTED');
  if (readiness?.shellBlockedUnderMcp !== true) reasons.push('the shell-stays-blocked check was not recorded');
  if (readiness?.refusalsRecorded !== true) reasons.push('tool refusals were not shown to be recorded');
  const joined = argv.join(' ');
  if (/danger|--full-auto|workspace-write|approval_policy|exec_policy|rules|bypass|windows.sandbox/i.test(joined)) reasons.push('the argv widens authority');
  const servers = new Set(argv.filter((a) => /^mcp_servers./.test(a)).map((a) => a.split('.')[1]));
  if (servers.size !== 1 || !servers.has('centcom_project')) reasons.push('the argv must register exactly the reviewed MCP server');
  if (!argv.some((a) => a.startsWith('mcp_servers.centcom_project.enabled_tools=["list_project_entries","read_project_text","get_project_file_metadata"]'))) reasons.push('the exact tool allowlist is missing');
  return { allowed: reasons.length === 0, reasons };
}

/** Deletes evidence directories whose newest file is older than the retention period. Never touches a run that is in progress. */
export function purgeExpiredEvidence({ root, days = EVIDENCE_LIMITS.retentionDays, nowMs = Date.now() }) {
  const base = evidenceBase(root);
  const purged = [];
  if (!fs.existsSync(base)) return purged;
  for (const name of fs.readdirSync(base)) {
    const d = path.join(base, name);
    if (!LABEL.test(name) || !fs.statSync(d).isDirectory() || fs.existsSync(path.join(d, 'IN_PROGRESS'))) continue;
    const newest = Math.max(...fs.readdirSync(d).map((f) => fs.statSync(path.join(d, f)).mtimeMs), 0);
    if (nowMs - newest > days * 86_400_000) { fs.rmSync(d, { recursive: true, force: true }); purged.push(name); }
  }
  return purged;
}

if (process.argv[1] && import.meta.url.endsWith(path.basename(process.argv[1])) && process.argv[2] === 'cleanup') {
  const root = fs.realpathSync.native(path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\//, '')), '..', '..'));
  const r = cleanupScratch({ root, label: process.argv[3] ?? '', confirm: process.argv[4] });
  console.log(JSON.stringify(r));
  process.exit(r.ok ? 0 : 1);
}
