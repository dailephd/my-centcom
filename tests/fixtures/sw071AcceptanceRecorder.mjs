import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { redactText } from '../../apps/daemon/dist/runtime/evidenceRedaction.js';
import { CODEX_MCP_ONLY_MODEL } from '../../apps/daemon/dist/plugins/drivers/codexModelCompatibility.js';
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
  if (env.SW067_MODEL === '1' || env.SW076_MODEL === '1') return { ok: false, reason: 'ACCEPTANCE_RUNNING' };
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

// ---------------------------------------------------------------------------------------------------------------------------------------------------
// SW-075 CAPABILITY-SPECIFIC READINESS. The SW-071/072 gate describes SHELL-based repository inspection. MCP read-only inspection and a model-backed MCP run are different
// capabilities with independent outcomes; one never upgrades another:
//   SHELL_INSPECTION ........... BLOCKED/UNRESOLVED (Codex's exec policy forbids the unmatched read command; nothing here changes that)
//   MCP_READ_ONLY_INSPECTION ... VERIFIED only when the recorded runtime evidence AND the reviewed argv (exact tool surface) AND the acceptance scope all hold
//   MODEL_MCP_EXECUTION ........ NOT_VERIFIED until a real model has actually used the tool; a run additionally needs a FRESH user authorization passed in by the caller (never a file)
// -----------------------------------------------------------------------------------------------------------------------------------------------------
export const CAPABILITIES = Object.freeze(['SHELL_INSPECTION', 'MCP_READ_ONLY_INSPECTION', 'MODEL_MCP_EXECUTION']);
export const REQUIRED_DISABLED_FEATURES = Object.freeze(['shell_tool', 'unified_exec', 'view_image', 'goals', 'multi_agent', 'multi_agent_v2', 'image_generation', 'apps', 'plugins', 'browser_use', 'browser_use_external', 'computer_use', 'in_app_browser', 'tool_suggest', 'skill_search', 'code_mode', 'memories', 'sleep_tool', 'hooks']);
/** SW-077: evidence a model-backed run additionally requires (run-scoped view confinement, provider-rejection handling, reviewed model selection). */
export const VIEW_MODE_EVIDENCE_KEYS = Object.freeze(['projectViewConfinement', 'providerRejectionHandled', 'modelSelectionReviewed']);
const EVIDENCE_KEYS = Object.freeze(['toolSurfaceExact', 'shellUnavailable', 'viewImageUnavailable', 'applyPatchUnavailable', 'refusalsAudited', 'duplicateExecutionPrevented', 'builtinProjectReadsClosed']);

/** Does this argv carry the reviewed MCP-only tool surface? Returns the list of missing/forbidden items (empty = exact). */
export function toolSurfaceDefects(argv) {
  const defects = [];
  const cfg = argv.filter((a, i) => argv[i - 1] === '-c');
  const get = (k) => cfg.find((c) => c.startsWith(k + '='));
  if (get('model') !== `model="${CODEX_MCP_ONLY_MODEL}"`) defects.push('model is not the reviewed compatibility selection (' + CODEX_MCP_ONLY_MODEL + ')');
  if (get('web_search') !== 'web_search="disabled"') defects.push('hosted web_search is not disabled');
  if (get('project_doc_max_bytes') !== 'project_doc_max_bytes=0') defects.push('project documents (AGENTS.md) are not disabled');
  if (get('skills') !== 'skills={include_instructions=false}') defects.push('skill instructions are not disabled');
  if (!get('model_catalog_json')) defects.push('the apply_patch-free reviewed catalogue is not set');
  const feat = get('features');
  const off = feat ? new Set([...feat.matchAll(/([a-z_0-9]+)=false/g)].map((m) => m[1])) : new Set();
  for (const f of REQUIRED_DISABLED_FEATURES) if (!off.has(f)) defects.push('feature ' + f + ' is not disabled');
  if (feat && /=true/.test(feat)) defects.push('a feature is enabled by the features table');
  return defects;
}

/**
 * Decides whether a capability may be exercised. Pure. `readiness` is the recorded per-capability record; `freshUserAuthorization` (MODEL_MCP_EXECUTION only) is supplied by the caller
 * of the one authorized run and is never read from a file.
 */
export function capabilityRunGate({ capability, readiness, argv, legacyShellGate, scope, freshUserAuthorization }) {
  const reasons = [];
  if (!CAPABILITIES.includes(capability)) return { allowed: false, capability, reasons: ['unknown capability'] };
  const rec = readiness?.capabilities?.[capability];
  if (capability === 'SHELL_INSPECTION') {
    // the old pathway stays exactly as restrictive as before: it needs its own recorded VERIFIED and the SW-072/073 gate; MCP readiness can never open it
    if (rec?.status !== 'VERIFIED') reasons.push('SHELL_INSPECTION is ' + (rec?.status ?? 'missing') + ', not VERIFIED');
    if (!legacyShellGate || legacyShellGate.allowed !== true) reasons.push('the SW-072/073 shell model-run gate does not allow it');
    return { allowed: reasons.length === 0, capability, reasons };
  }
  const mcp = readiness?.capabilities?.MCP_READ_ONLY_INSPECTION;
  if (mcp?.status !== 'VERIFIED') reasons.push('MCP_READ_ONLY_INSPECTION is ' + (mcp?.status ?? 'missing') + ', not VERIFIED');
  for (const k of (Array.isArray(mcp?.requiredEvidence) ? mcp.requiredEvidence : EVIDENCE_KEYS)) if (mcp?.evidence?.[k] !== true) reasons.push('evidence missing: ' + k);
  if (capability === 'MODEL_MCP_EXECUTION') for (const k of VIEW_MODE_EVIDENCE_KEYS) if (!(mcp?.requiredEvidence ?? []).includes(k) || mcp?.evidence?.[k] !== true) reasons.push('readiness does not cover ' + k + ' (record predates SW-077)');
  reasons.push(...mcpModelRunGate({ readiness: { mcpProjectRead: mcp?.evidence?.mcpRuntime, shellBlockedUnderMcp: mcp?.evidence?.shellUnavailable === true, refusalsRecorded: mcp?.evidence?.refusalsAudited === true }, argv }).reasons);
  for (const d of toolSurfaceDefects(argv)) reasons.push('tool surface: ' + d);
  if (scope?.ok !== true) reasons.push('acceptance scope is not a verified disposable repository' + (scope?.violations?.length ? ': ' + scope.violations.join('; ') : ''));
  if (capability === 'MODEL_MCP_EXECUTION') {
    if (typeof freshUserAuthorization !== 'string' || freshUserAuthorization.trim().length < 8) reasons.push('no fresh user authorization for this model-backed invocation');
    if (rec?.status === 'VERIFIED') reasons.push('a model-backed run was already recorded as VERIFIED: one invocation per authorization, no automatic retry');
  }
  return { allowed: reasons.length === 0, capability, reasons };
}

/**
 * Builds the per-capability readiness record from observed evidence. MCP_READ_ONLY_INSPECTION is VERIFIED only if every evidence flag is true; the other two never become VERIFIED
 * here: SHELL_INSPECTION stays as recorded by SW-071..073, MODEL_MCP_EXECUTION requires an observed real-model run.
 */
export function buildCapabilityReadiness({ evidence, shellStatus = 'BLOCKED', recordedBy = 'SW-075', now = () => new Date(), extraKeys = [] }) {
  const required = [...EVIDENCE_KEYS, ...extraKeys];
  const ok = [...required, 'endToEndProven'].every((k) => evidence?.[k] === true) && evidence?.mcpRuntime === 'RUNTIME_VERIFIED_SCRIPTED';
  return {
    schemaVersion: 1, recordedBy, recordedAt: now().toISOString(),
    capabilities: {
      SHELL_INSPECTION: { status: shellStatus, reason: 'Codex 0.167.0 forbids the unmatched read command under the restricted identity (SW-072/073); not changed by MCP work' },
      MCP_READ_ONLY_INSPECTION: { status: ok ? 'VERIFIED' : 'NOT_VERIFIED', scope: 'DISPOSABLE_REPOSITORY_ONLY', requiredEvidence: required, directOsReadOfWholeProject: 'REMAINS (the restricted identity can read the approved project directly; no model-visible tool uses it)', evidence: evidence ?? {} },
      MODEL_MCP_EXECUTION: { status: 'NOT_VERIFIED', reason: 'no real model has used the tool; requires a fresh user authorization and exactly one invocation' },
    },
  };
}

/**
 * ACCEPTANCE SCOPE. The restricted identity can read the whole approved project directly (measured, SW-075), so the MCP policy is NOT an exclusive-access boundary for it. The only
 * repository a model-backed acceptance may use is therefore a disposable, secret-free one. This checks that mechanically: location, size, no links/nested repositories, nothing the
 * project-read policy withholds (other than the repository's own .git), a Git configuration without remotes or credential helpers, and no secret-shaped content.
 * `validatePath(relative)` is the project-read policy (C07 validateRelativePath).
 */
/** True when the directory's ACL grants anything to the RESTRICTED SID (S-1-5-12, SDDL alias RC). Locale-independent: parses an `icacls /save` SDDL record. */
export function hasRestrictedGrant(dir) {
  const f = path.join(path.dirname(path.resolve(dir)), `.acl-${process.pid}-${Date.now()}.tmp`);
  try {
    execFileSync(path.join(process.env.SystemRoot, 'System32', 'icacls.exe'), [dir, '/save', f, '/c'], { windowsHide: true, stdio: 'ignore' });
    const text = fs.readFileSync(f, 'utf16le');
    return /;;;(RC|S-1-5-12)\)/.test(text);
  } finally { try { fs.rmSync(f, { force: true }); } catch { /* best effort */ } }
}

export function assessDisposableAcceptanceScope({ repo, allowedBase, validatePath, maxFiles = 64, maxTotalBytes = 1_048_576, requireNoRestrictedGrant = false }) {
  const violations = [];
  // SW-077: with a run-scoped project view the agent must not hold a direct read grant on the ORIGINAL. Measured by the trusted identity from the ACL itself (SDDL alias RC = S-1-5-12).
  if (requireNoRestrictedGrant) { try { if (hasRestrictedGrant(repo)) violations.push('the restricted agent identity holds a read grant on the original repository (direct read possible)'); } catch { violations.push('the repository ACL could not be measured'); } }
  const abs = path.resolve(repo); const base = path.resolve(allowedBase);
  const rel0 = path.relative(base, abs);
  if (rel0 === '' || rel0.startsWith('..') || path.isAbsolute(rel0)) violations.push('repository is not inside the disposable base directory');
  let files = 0; let bytes = 0;
  const SECRET = /(-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|xox[abp]-[A-Za-z0-9-]{10,}|password\s*[:=]\s*\S+|secret\s*[:=]\s*\S+)/i;
  const walk = (dir, relParts) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name); const parts = [...relParts, e.name];
      if (e.isSymbolicLink()) { violations.push('link: ' + parts.join('/')); continue; }
      if (parts[0] === '.git') {
        const cfgPath = path.join(full, 'config');
        if (parts.length === 1 && fs.existsSync(cfgPath)) { const c = fs.readFileSync(cfgPath, 'utf8'); if (/\[remote /i.test(c) || /credential/i.test(c) || /https?:\/\/[^\s/]*@/.test(c)) violations.push('git config has a remote or credential setting'); }
        continue; // the repository's own metadata is the one tolerated policy-withheld tree (the MCP policy refuses it; a freshly created repository holds no secrets)
      }
      if (e.isDirectory()) { if (fs.existsSync(path.join(full, '.git'))) violations.push('nested repository: ' + parts.join('/')); walk(full, parts); continue; }
      files += 1; const size = fs.statSync(full).size; bytes += size;
      if (!validatePath(parts.join('/')).ok) violations.push('policy-withheld file present: ' + parts.join('/'));
      else if (size <= 65536 && SECRET.test(fs.readFileSync(full, 'latin1'))) violations.push('secret-shaped content: ' + parts.join('/'));
    }
  };
  if (violations.length === 0) { try { walk(abs, []); } catch (e) { violations.push('unreadable: ' + String(e && e.code)); } }
  if (files > maxFiles) violations.push('too many files');
  if (bytes > maxTotalBytes) violations.push('too large');
  return { ok: violations.length === 0, violations, files, bytes, claim: 'MCP_POLICY_IS_API_ENFORCED_ONLY; THE_RESTRICTED_IDENTITY_CAN_READ_THIS_REPOSITORY_DIRECTLY' };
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
