/**
 * Side panel (C11): untrusted presentation and user input only. It never performs HTTP, never receives
 * the daemon credential and never stores anything. Every action is an explicit button press that sends one
 * typed message to the secure worker; secret inputs are cleared as soon as a request is sent.
 */

// Pure diagnostics vocabulary only (a dedicated subpath: no schema library is bundled into the panel).
import { describeObservedProcess, OPERATION_LABELS, describeFailure, formatDiagEvent, formatFailure, makeDiagEvent, newCorrelationId, type DiagEventV1, type FailureDetailV1 } from '@my-centcom/contracts/diagnostics';

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element ${id}`);
  return el as T;
};

const input = (id: string): HTMLInputElement => $<HTMLInputElement>(id);

interface WorkerReply {
  ok?: boolean;
  type?: string;
  code?: string;
  /** The worker's correlated, actionable description of a failure (SW-062). */
  diag?: FailureDetailV1;
  text?: string;
  port?: number;
  runId?: string;
  lifecycleState?: string;
  duplicate?: boolean;
  updatedAt?: string;
  consent?: string;
  /** RETURN_TEXT (SW-065 Copy Result) and REBOUND. */
  returnId?: string; sha256?: string; bytes?: number;
  receipt?: { returnId?: string; runId?: string; sha256?: string; bytes?: number; insertionMode?: string; editor?: string; readback?: string; submission?: string };
  view?: {
    returnId?: string; provenance?: string;
    captureId?: string; text?: string; sha256?: string; bytes?: number; source?: string; state?: string; fidelity?: string;
    attestation?: string; expiresAt?: string; warnings?: string[];
  };
}

/** Panel-side events (memory only, bounded). They are exported together with the worker's events. */
const panelEvents: DiagEventV1[] = [];
function plog(level: DiagEventV1['level'], operation: string, event: string, correlationId?: string, meta?: unknown): void {
  panelEvents.push(makeDiagEvent({ level, component: 'PANEL', operation, event, outcome: level === 'INFO' ? 'OK' : 'FAILED', ...(correlationId ? { correlationId } : {}), ...(meta ? { meta } : {}) }));
  if (panelEvents.length > 100) panelEvents.splice(0, panelEvents.length - 100);
}

async function send(message: Record<string, unknown>): Promise<WorkerReply> {
  const type = String(message.type ?? '');
  const unavailable = (why: string): WorkerReply => {
    const corr = newCorrelationId(); // the worker never saw this request, so the panel mints the id and logs it itself
    plog('ERROR', type, 'WORKER_UNAVAILABLE', corr, { why });
    return { ok: false, code: 'WORKER_UNAVAILABLE', diag: describeFailure({ operation: OPERATION_LABELS[type] ?? type, code: 'WORKER_UNAVAILABLE', correlationId: corr, component: 'PANEL', note: why }) };
  };
  try {
    const reply = (await chrome.runtime.sendMessage(message)) as WorkerReply | undefined;
    if (!reply || typeof reply !== 'object') return unavailable('EMPTY_REPLY');
    if (!reply.ok) plog('WARN', type, String(reply.code ?? 'UNKNOWN'), reply.diag?.correlationId);
    return reply;
  } catch {
    return unavailable('SEND_REJECTED');
  }
}

/** Text is written with textContent only: nothing from the worker or daemon is ever interpreted as HTML. */
function show(id: string, text: string): void {
  $(id).textContent = text;
}

const failureText = (r: WorkerReply): string =>
  formatFailure(r.diag ?? describeFailure({ operation: 'The request', code: String(r.code ?? 'UNKNOWN').slice(0, 40) }));

const describe = (r: WorkerReply): string => {
  if (!r.ok) return failureText(r);
  switch (r.type) {
    case 'PAIRED': return `PAIRED 127.0.0.1:${r.port}`;
    case 'CAPTURED': return `CAPTURED ${r.view?.bytes} bytes sha256=${r.view?.sha256} ${r.view?.state}`;
    case 'NO_CAPTURE_HELD': return 'NO_CAPTURE_HELD';
    case 'RETURN_PREPARED': return `RETURN_PREPARED ${r.view?.bytes} bytes sha256=${r.view?.sha256} ${r.view?.state}`;
    case 'NO_RETURN_HELD': return 'NO_RETURN_HELD';
    case 'INSERTED': return `INSERTED ${r.receipt?.bytes} bytes sha256=${r.receipt?.sha256} readback=${r.receipt?.readback} ${r.receipt?.submission}`;
    case 'PREPARED': return `${r.runId} ${r.lifecycleState}${r.duplicate ? ' (duplicate request, same run)' : ''}`;
    case 'CANCEL_ACCEPTED': return `${r.runId} ${r.lifecycleState} (accepted; check status for the final state)`;
    case 'STATUS': return `${r.runId} ${r.lifecycleState}`;
    case 'DECISION': return `${r.runId} ${r.lifecycleState}${r.duplicate ? ' (duplicate, no new event)' : ''}`;
    case 'DISCONNECTED': return 'DISCONNECTED';
    case 'DIAGNOSTICS': return `DIAGNOSTICS ${r.text ? r.text.split('\n').length : 0} lines`;
    // SW-065: the one-click workflow replies (SW-062) were missing here, so every successful Run, rebind, default change or Start over printed
    // UNEXPECTED_REPLY in the status line although the worker had answered correctly. Every reply type the worker can send is named now.
    case 'RUN_STARTED': return `RUN_STARTED ${r.runId} ${r.lifecycleState}${r.duplicate ? ' (duplicate click, same run)' : ''}`;
    case 'REBOUND': return `REBOUND ${r.returnId}`;
    case 'DEFAULT_SAVED': return 'DEFAULT_SAVED';
    case 'DISMISSED': return 'DISMISSED';
    case 'WORKFLOW': return `WORKFLOW ${(r as unknown as { view?: { phase?: string } }).view?.phase ?? ''}`;
    case 'RETURN_TEXT': return `RESULT_RELEASED_FOR_COPY ${r.bytes} bytes`;
    default: return `UNEXPECTED_REPLY type=${String(r.type ?? 'NONE').replace(/[^A-Z_]/g, '').slice(0, 40) || 'NONE'}`;
  }
};

/** One in-flight action at a time: the buttons are disabled until the worker answers. */
const buttons = ['pair-btn', 'disconnect-btn', 'capture-btn', 'dispatch-btn', 'prepare-btn', 'status-btn', 'approve-btn', 'cancel-btn', 'prepare-return-btn', 'insert-return-btn'];
let inFlight = false;

async function act(message: Record<string, unknown>, target: string, after?: (r: WorkerReply) => void): Promise<void> {
  if (inFlight) return;
  inFlight = true;
  for (const b of buttons) $<HTMLButtonElement>(b).disabled = true;
  try {
    const reply = await send(message);
    show(target, describe(reply));
    show('result', describe(reply));
    after?.(reply);
  } finally {
    for (const b of buttons) $<HTMLButtonElement>(b).disabled = false;
    inFlight = false;
  }
}

$('pair-btn').addEventListener('click', () => {
  const portText = input('port').value.trim();
  if (!/^[0-9]{1,5}$/.test(portText)) {
    plog('WARN', 'PAIR', 'INVALID_FIELD', undefined, { field: 'port' });
    show('conn-status', formatFailure(describeFailure({ operation: OPERATION_LABELS.PAIR, code: 'INVALID_FIELD', component: 'PANEL', fields: [{ field: 'port', reason: portText.length === 0 ? 'EMPTY' : 'BAD_FORMAT' }] })));
    return;
  }
  const message = {
    type: 'PAIR',
    port: Number(portText),
    challengeId: input('challenge-id').value.trim(),
    code: input('pair-code').value.trim(),
  };
  input('pair-code').value = ''; // the one-time code is never kept in the page
  void act(message, 'conn-status');
});

/** Inert preview of the worker-held snapshot: textContent only, a read-only <pre>, never an input. */
function renderCapture(r: WorkerReply): void {
  const v = r.view;
  if (!r.ok || !v) {
    show('cap-meta', r.ok ? 'Nothing captured.' : failureText(r));
    show('cap-text', '');
    return;
  }
  show('cap-text', String(v.text ?? ''));
  show('cap-meta', [
    `captureId=${v.captureId}`, `${v.bytes} bytes`, `sha256=${v.sha256}`, `source=${v.source}`, `state=${v.state}`, `expires=${v.expiresAt}`,
    `fidelity=${v.fidelity}`, `attestation=${v.attestation}`, ...(v.warnings ?? []).map((w) => `WARNING ${w}`),
  ].join('\n'));
}

$('capture-btn').addEventListener('click', () => {
  // The target is whichever tab is active in the last focused window. The worker re-validates it (allowlisted origin, active, top frame).
  void (async () => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const message = { type: 'CAPTURE', tabId: typeof tab?.id === 'number' ? tab.id : -1, userActivation: navigator.userActivation.isActive };
    await act(message, 'run-status', renderCapture);
  })();
});

/** Inert preview of the worker-held return snapshot: textContent only, a read-only <pre>. */
function renderReturn(r: WorkerReply): void {
  const v = r.view;
  if (!r.ok || !v) {
    show('ret-meta', r.ok ? 'Nothing prepared.' : failureText(r));
    show('ret-text', '');
    return;
  }
  show('ret-text', String(v.text ?? ''));
  show('ret-meta', [
    `returnId=${v.returnId}`, `${v.bytes} bytes`, `sha256=${v.sha256}`, `source=${v.source}`, `state=${v.state}`, `provenance=${v.provenance}`,
    ...(v.warnings ?? []).map((w) => `WARNING ${w}`),
  ].join('\n'));
}

$('prepare-return-btn').addEventListener('click', () => {
  void act({ type: 'PREPARE_RETURN', runId: input('run-id').value.trim() }, 'run-status', renderReturn);
});

$('insert-return-btn').addEventListener('click', () => {
  // The user's own click is the only trigger; the worker re-validates everything and refuses without it.
  const id = /^returnId=(\S+)/m.exec($('ret-meta').textContent ?? '')?.[1] ?? '';
  const message = { type: 'INSERT_RETURN', returnId: id, userActivation: navigator.userActivation.isActive };
  void act(message, 'run-status', (r) => {
    if (r.ok && r.type === 'INSERTED') show('ret-meta', `${$('ret-meta').textContent ?? ''}\nINSERTED readback=${r.receipt?.readback} ${r.receipt?.submission}`);
  });
});

$('dispatch-btn').addEventListener('click', () => {
  const id = /^captureId=(\S+)/m.exec($('cap-meta').textContent ?? '')?.[1] ?? '';
  const message = { type: 'DISPATCH', captureId: id, projectId: input('cap-project').value.trim(), pluginId: input('cap-plugin').value.trim(), operationId: input('cap-operation').value.trim() };
  void act(message, 'run-status', (r) => {
    if (r.ok && r.type === 'PREPARED' && typeof r.runId === 'string') input('run-id').value = r.runId;
  });
});

$('prepare-btn').addEventListener('click', () => {
  const textarea = $<HTMLTextAreaElement>('prep-prompt');
  const message = {
    type: 'PREPARE',
    projectId: input('prep-project').value.trim(),
    pluginId: input('prep-plugin').value.trim(),
    operationId: input('prep-operation').value.trim(),
    prompt: textarea.value, // exact text: no trimming, no rewriting
  };
  textarea.value = ''; // the prompt is not kept in the page once it has been handed to the worker
  void act(message, 'run-status', (r) => {
    if (r.ok && r.type === 'PREPARED' && typeof r.runId === 'string') input('run-id').value = r.runId;
  });
});

$('disconnect-btn').addEventListener('click', () => {
  void act({ type: 'DISCONNECT' }, 'conn-status');
});

$('status-btn').addEventListener('click', () => {
  void act({ type: 'GET_STATUS', runId: input('run-id').value.trim() }, 'run-status');
});

$('approve-btn').addEventListener('click', () => {
  const message = {
    type: 'APPROVE',
    runId: input('run-id').value.trim(),
    approvalId: input('approval-id').value.trim(),
    approvalCode: input('approval-code').value.trim(),
  };
  input('approval-code').value = ''; // one-time proof is consumed, never retained
  void act(message, 'run-status');
});

$('cancel-btn').addEventListener('click', () => {
  void act({ type: 'CANCEL', runId: input('run-id').value.trim(), reason: input('cancel-reason').value }, 'run-status');
});

// ---------------------------------------------------------------------------------------------------------------------------------------------
// SW-062 one-click workflow. The panel renders what the worker reports (which in turn is the daemon's durable state) and offers ONE primary action per
// phase: Run, (local risk confirmation is shown, never clicked here), Insert Draft. Status arrives by a bounded long-poll; there is no "Check status" step.
// ---------------------------------------------------------------------------------------------------------------------------------------------

interface WfOp { projectId: string; pluginId: string; operationId: string; effectClass: string; consent: string; projectLabel?: string; agentLabel?: string; coding?: boolean; strictReady?:boolean }
interface Activity { runId:string; cursor:string; collectedAt:string; daemonVersion:string; phase:string; startedAt:string; truncated:boolean; events: {id:string;ts:string;component:string;severity:string;status:string;kind:string;summary:string;runId:string}[] }
interface WfView {
  activity?: Activity | null;
  daemonHealth?:{state:string;version:string;observedAt:string|null;activityFreshness:string};
  version: number; phase: string; connection: string;
  operations: WfOp[]; preferred: { projectId: string; pluginId: string; operationId: string } | null;
  capture: { captureId: string; text: string; sha256: string; bytes: number; source: string; state: string; expiresAt: string; fidelity?: string; lineEndingsNormalized?: number } | null;
  run: { runId: string; lifecycleState: string; consent: string; failure?: { category: string; basis: string; causeDetermined: boolean; correlationId: string } | null } | null;
  ret: { returnId: string; text: string; sha256: string; bytes: number; state: string; code: string | null; rebinds: number } | null;
  problem: FailureDetailV1 | null;
}

let wf: WfView | undefined;
let wfVersion = -1;
let editorCapture = '';
let editorOriginal = '';
let taskDirty = false;
const editor = () => $<HTMLTextAreaElement>('task-editor');
editor().addEventListener('input', () => {
  taskDirty = editor().value !== editorOriginal;
  show('task-fidelity', taskDirty ? 'Edited. Exact UTF-8 text will be verified before dispatch.' : 'Captured preview. Review formatting before running.');
});
// Keep literal tabs in the editor instead of moving focus; Shift+Tab retains normal keyboard navigation.
editor().addEventListener('keydown', e => {
  if (e.key === 'Tab' && !e.shiftKey) { e.preventDefault(); editor().setRangeText('\t', editor().selectionStart, editor().selectionEnd, 'end'); editor().dispatchEvent(new Event('input')); }
});

const friendly = (id:string) => id.replace(/^(project|plugin|op)\./, '').replace(/[._-]+/g, ' ');
function renderSelectors(v:WfView) {
  const project = $<HTMLSelectElement>('task-project'), agent = $<HTMLSelectElement>('task-agent');
  const selected = selectedTrustTarget() ?? v.operations.find(o => v.preferred && opKey(o) === opKey(v.preferred)) ?? v.operations[0];
  const options = (sel:HTMLSelectElement, entries:{value:string;label:string}[], value?:string) => {
    const signature = JSON.stringify(entries);
    if (sel.dataset.items !== signature) { sel.textContent = ''; for (const item of entries) { const o = document.createElement('option'); o.value=item.value; o.textContent=item.label; sel.appendChild(o); } sel.dataset.items=signature; }
    if (value !== undefined) sel.value=value;
  };
  const projects = [...new Map(v.operations.map(o=>[o.projectId,o])).values()];
  options(project,projects.map(o=>({value:o.projectId,label:o.projectLabel ?? friendly(o.projectId)})),selected?.projectId);
  options(agent,v.operations.filter(o=>o.projectId===project.value).map(o=>({value:opKey(o),label:o.agentLabel ?? `${friendly(o.pluginId)} (${friendly(o.operationId)})`})),selected ? opKey(selected) : undefined);
  project.disabled = agent.disabled = !['NO_CAPTURE','CAPTURED'].includes(v.phase) || wfInFlight;
}
function selectTaskOperation() {
  const project=$<HTMLSelectElement>('task-project'), agent=$<HTMLSelectElement>('task-agent');
  const o=wf?.operations.find(o=>opKey(o)===agent.value && o.projectId===project.value) ?? wf?.operations.find(o=>o.projectId===project.value);
  if (!o) return;
  $<HTMLSelectElement>('wf-op').value=opKey(o);
  input('wf-coding-mode').checked=o.coding === true;
  $('wf-op').dispatchEvent(new Event('change'));
}
$('task-project').addEventListener('change',selectTaskOperation);
$('task-agent').addEventListener('change',selectTaskOperation);
let advancedTouched = false;
$('advanced').addEventListener('toggle', () => { advancedTouched = true; });

const opKey = (o: { projectId: string; pluginId: string; operationId: string }): string => `${o.projectId} ${o.pluginId} ${o.operationId}`;
const shortHost = (u: string): string => { try { const x = new URL(u); return `${x.origin}${x.pathname.length > 1 ? ' (conversation)' : ''}`; } catch { return 'the source tab'; } };

const PHASE_TEXT: Record<string, string> = {
  CONNECTING: 'Connecting to the local daemon...',
  REPAIR: 'Not connected to the local daemon.',
  NO_CAPTURE: 'Select an instruction on the page, then click the my-centcom toolbar icon. Or copy it with the message\'s Copy button, click the toolbar icon on that conversation, then "Paste copied text".',
  CAPTURED: 'Captured. Review the text, then click Run.',
  AWAITING_RISK_APPROVAL: 'Waiting for your local confirmation.',
  QUEUED: 'Queued...',
  RUNNING: 'Running...',
  COMPLETED: 'Completed. Preparing the result...',
  RETURN_READY: 'Result ready. Review it, then click Insert Draft, or Copy Result and paste it yourself.',
  INSERTED_UNSENT: 'Inserted as an UNSENT draft. Review it in the conversation and send it yourself.',
  RETURN_STALE: 'The original conversation tab changed, so nothing was inserted.',
  INSERT_FAILED: 'Insert Draft failed; nothing was sent and the result is kept. Click Copy Result, then paste it into the message box yourself (Ctrl+V).',
  FAILED: 'The run failed. Nothing was returned.',
  UNKNOWN: 'The run outcome is UNKNOWN (for example the daemon stopped during it). It is never restarted automatically.',
  CANCELLED: 'The run was cancelled.',
};

/** Phases in which a finished result is held and can be copied (an insertion failure never loses it; copying never changes the phase). */
const RESULT_PHASES = ['RETURN_READY', 'INSERT_FAILED', 'RETURN_STALE', 'INSERTED_UNSENT'];
/** Phases in which a new paste may start a new task (never while a run or an un-inserted result is pending, so a result is not pushed out of view). */
const PASTE_PHASES = ['NO_CAPTURE', 'CAPTURED', 'INSERTED_UNSENT', 'FAILED', 'CANCELLED', 'UNKNOWN'];

/** The last failed action in this panel (cleared by the next successful one), so a refresh never erases the only explanation the user got. */
let actionFailure: WorkerReply | undefined;
/**
 * Copy Result outcome per return id (panel memory only): the latest receipt or failure, and how many copies succeeded. A receipt describes what THIS
 * panel wrote to the clipboard; nothing is claimed beyond that (not inserted, not sent).
 */
const copyReceipts = new Map<string, { line: string; count: number }>();
/** What the user's last paste looked like before it was sent (panel memory only): shown next to the preview of the capture it produced. */
let pasteInfo: { text: string; crToLf: number; html: boolean; markdownHint: boolean } | undefined;
let copyInFlight = false;

function captureDescription(c: NonNullable<WfView['capture']>): string[] {
  if (c.fidelity === 'EDITED_TASK_TEXT') return [`Edited task: ${c.bytes} UTF-8 bytes; durable preview verified. Original page source is not inferred.`];
  if (c.fidelity === 'PASTED_PLAIN_TEXT') {
    const out = [`${c.bytes} bytes you pasted (the plain-text clipboard content), for the conversation ${shortHost(c.source)}. Text copied with the assistant message's own Copy button is normally its Markdown source; that is not verified.`];
    // SW-066: the normalization count is part of the stored capture (it survives a refresh and a restart), not just this panel's memory.
    if ((c.lineEndingsNormalized ?? 0) > 0) out.push(`Line breaks normalized: ${c.lineEndingsNormalized} Windows CRLF/CR line break(s) became LF. Nothing else was changed.`);
    else out.push('Line breaks: no CRLF/CR was converted; the text is exactly what the clipboard held.');
    if (pasteInfo && pasteInfo.text === c.text) {
      if (pasteInfo.html) out.push('The clipboard also held an HTML version; it was ignored (plain text only, never HTML).');
      out.push(pasteInfo.markdownHint ? 'Markdown syntax detected (heuristic): it is kept exactly as typed characters.' : 'No Markdown syntax detected (heuristic).');
    }
    return out;
  }
  return [
    `${c.bytes} bytes from ${shortHost(c.source)}. Rendered selection text (not the original Markdown source).`,
    'Source limitation: a selection carries only what the page displays. Markdown markers such as code fences cannot be recovered from it and are not added back. To keep them, use the message\'s own Copy button and "Paste copied text".',
  ];
}

let trustState: { key: string; scopeKey: string; challenge: string; warningVersion: 'trusted-cli-proposal-v1'; enabled: boolean; expiresAt?:number } | undefined;
let trustKey = '';
const trustedMode = () => $<HTMLSelectElement>('model-mode').value === 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY';
function selectedTrustTarget() { return wf?.operations.find(x => opKey(x) === $<HTMLSelectElement>('wf-op').value); }
async function refreshTrust() {
  const o = selectedTrustTarget(); const key = o ? opKey(o) : '';
  trustState = undefined;
  $('trusted-cli').hidden = !trustedMode();
  if (!o || !trustedMode()) return;
  const r = await send({ type: 'TRUSTED_CONSENT', projectId: o.projectId, pluginId: o.pluginId, operationId: o.operationId, action: 'status', userActivation: false });
  if (!trustedMode() || opKey(selectedTrustTarget() ?? o) !== key) return;
  const d = (r as unknown as { data?: { scopeKey: string; challenge: string; warningVersion: 'trusted-cli-proposal-v1'; enabled: boolean; expiresAt?:number; warning: string; cliSha256: string } }).data;
  if (r.ok && d) { trustState = { key, scopeKey: d.scopeKey, challenge: d.challenge, warningVersion: d.warningVersion, enabled: d.enabled, expiresAt:d.expiresAt }; show('trusted-warning', d.warning); show('trusted-status', (d.enabled ? 'Enabled with scoped consent' : 'Disabled - separate consent required') + '. CLI SHA-256: ' + d.cliSha256); }
  else show('trusted-status', 'Unavailable - authenticated project/operation consent could not be read.');
  $<HTMLButtonElement>('trusted-accept').disabled = !trustState || !input('trusted-ack').checked;
  $<HTMLButtonElement>('trusted-revoke').disabled = !trustState?.enabled;
  if (wf) renderWorkflow(wf);
}
async function decideTrust(action: 'accept' | 'revoke', activation: boolean) {
  const o = selectedTrustTarget(), t = trustState;
  if (!o || !t || t.key !== opKey(o) || !activation || (action === 'accept' && !input('trusted-ack').checked)) return;
  const fresh = await send({ type: 'TRUSTED_CONSENT', projectId: o.projectId, pluginId: o.pluginId, operationId: o.operationId, action: 'status', userActivation: false });
  const d = (fresh as unknown as { data?: { scopeKey: string; challenge: string; warningVersion: string } }).data;
  if (!fresh.ok || !d || d.scopeKey !== t.scopeKey || d.warningVersion !== t.warningVersion) { input('trusted-ack').checked = false; await refreshTrust(); show('trusted-status', 'Configuration changed. Review trust settings again.'); return; }
  const r = await send({ type: 'TRUSTED_CONSENT', projectId: o.projectId, pluginId: o.pluginId, operationId: o.operationId, action, challenge: d.challenge, warningVersion: t.warningVersion, userActivation: activation });
  input('trusted-ack').checked = false;
  await refreshTrust();
  if (!r.ok) show('trusted-status', 'Consent refused. Review the current project and CLI again.');
}
$('model-mode').addEventListener('change', () => { trustState = undefined; trustKey = 'changed'; input('trusted-ack').checked = false; if (wf) renderWorkflow(wf); });
$('review-trust').addEventListener('click',()=>{
  $<HTMLSelectElement>('model-mode').value='TRUSTED_LOCAL_CLI_PROPOSAL_ONLY';
  $('model-mode').dispatchEvent(new Event('change'));
});
$('wf-coding-mode').addEventListener('change', () => { if (wf) renderWorkflow(wf); });
$('trusted-ack').addEventListener('change', () => { $<HTMLButtonElement>('trusted-accept').disabled = !trustState || !input('trusted-ack').checked; });
$('trusted-accept').addEventListener('click', () => { void decideTrust('accept', navigator.userActivation.isActive); });
$('trusted-revoke').addEventListener('click', () => { void decideTrust('revoke', navigator.userActivation.isActive); });
function renderWorkflow(v: WfView): void {
  wf = v;
  // A previous proposal review must not hide this task's ordinary return controls.
  $('wf-primary').hidden = false;
  if (!v.run) { codingView = undefined; $('coding-review').hidden = true; $('wf-primary').hidden = false; }
  const lines: string[] = [];
  let text = '';
  if (v.phase === 'CAPTURED' && v.capture) { text = v.capture.text; lines.push(...captureDescription(v.capture)); }
  else if (v.ret && RESULT_PHASES.includes(v.phase)) { text = v.ret.text; lines.push(`${v.ret.bytes} bytes, sha256 ${v.ret.sha256.slice(0, 12)}..., reported by the operation (not verified output).`); }
  else if (v.capture && v.capture.state === 'CAPTURED_NOT_STORED') { text = v.capture.text; lines.push('Captured locally; it will be stored once the connection is repaired.'); }
  if (v.phase === 'AWAITING_RISK_APPROVAL') lines.push('This operation needs a separate confirmation on this computer. In a terminal run: npm run centcom -- confirm');
  if (v.phase === 'RETURN_STALE') lines.push('Open the conversation where you want the draft, click the toolbar icon there, then "Use this tab for the result" (the operation is not run again). Or click Copy Result and paste it wherever you choose.');
  if (v.run && v.phase !== 'CAPTURED') lines.push(`Run ${v.run.lifecycleState}${v.run.consent === 'RUN_CLICK' ? ' (started by your Run click)' : ''}.`);
  // SW-068: a failed execution shows its category, whether the cause is known, and the correlation id its evidence is stored under (npm run centcom -- diagnose <id>).
  if (v.run?.failure) lines.push(`Execution failure: ${v.run.failure.category} (${v.run.failure.causeDetermined ? 'cause observed' : v.run.failure.basis === 'INFERRED' ? 'cause only inferred' : 'cause NOT determined'}). Reference ${v.run.failure.correlationId}; details: npm run centcom -- diagnose ${v.run.failure.correlationId}`);
  if (v.problem) lines.push('', formatFailure(v.problem));
  if (actionFailure && actionFailure.diag?.correlationId !== v.problem?.correlationId) lines.push('', failureText(actionFailure));
  show('wf-status', v.phase === 'CAPTURED' && v.capture?.fidelity === 'PASTED_PLAIN_TEXT' ? 'Captured from your paste. Review the text, then click Run.' : PHASE_TEXT[v.phase] ?? v.phase);
  show('wf-detail', lines.join('\n'));
  show('wf-next', v.problem?.action ?? (actionFailure && !actionFailure.ok ? 'Action failed. Open diagnostics for the recorded reason; task and result are retained.' : v.phase === 'CAPTURED' ? 'Review project, agent and exact task, then Run task. Execution permissions are in Advanced; strict mode is the default.' : 'Review the current activity and available action.'));
  show('wf-text', text);
  if (v.capture && editorCapture !== v.capture.captureId) {
    editorCapture=v.capture.captureId; editorOriginal=v.capture.text; editor().value=v.capture.text; taskDirty=false;
    if (editor().value !== v.capture.text) show('wf-next','Fidelity warning: the browser editor cannot represent the original line endings exactly. Review and explicitly approve the displayed text.');
    show('task-fidelity', `${v.capture.fidelity === 'EDITED_TASK_TEXT' ? 'Edited' : 'Captured'} preview: ${v.capture.bytes} UTF-8 bytes. ${v.capture.fidelity === 'CAPTURED_RENDERED_TEXT' ? 'Fidelity warning: rendered selection may omit source formatting; correct here or paste Markdown source.' : 'Whitespace and literal characters retained; review before Run.'}`);
  }
  editor().disabled = v.phase !== 'CAPTURED' || wfInFlight;
  editor().hidden = !v.capture || !['CAPTURED','REPAIR'].includes(v.phase);
  renderActivity(v);
  const hasResult = Boolean(v.ret) && RESULT_PHASES.includes(v.phase);
  $('wf-text').hidden = !hasResult;
  $('wf-copy').hidden = !hasResult;
  $('wf-select').hidden = !hasResult;
  const receipt = hasResult && v.ret ? copyReceipts.get(v.ret.returnId) : undefined;
  if (!copyInFlight) show('wf-copy-status', receipt ? `${receipt.line}${receipt.count > 1 && receipt.line.startsWith('COPIED_TO_CLIPBOARD') ? ` (copied ${receipt.count} times; same bytes each time)` : ''}` : '');
  const canPaste = PASTE_PHASES.includes(v.phase);
  $('wf-paste').hidden = !canPaste;
  if (!canPaste) $('wf-paste-area').hidden = true;

  const sel = $<HTMLSelectElement>('wf-op');
  const want = v.operations.map(opKey).join('|');
  if (sel.dataset.ops !== want) {
    sel.textContent = '';
    for (const o of v.operations) {
      const opt = document.createElement('option');
      opt.value = opKey(o);
      opt.textContent = `${o.pluginId} / ${o.operationId} (${o.effectClass}${o.consent === 'RUN_CLICK' ? '' : ', needs local confirmation'}) in ${o.projectId}`;
      sel.appendChild(opt);
    }
    sel.dataset.ops = want;
    if (v.preferred) sel.value = opKey(v.preferred);
    input('wf-coding-mode').checked = v.operations.find(o=>opKey(o)===sel.value)?.coding === true;
  }
  $('wf-op-label').hidden = true;
  renderSelectors(v);

  const primary = $<HTMLButtonElement>('wf-primary');
  const label: Record<string, string> = { CAPTURED: 'Run task', RETURN_READY: 'Insert Draft', INSERT_FAILED: 'Insert Draft', REPAIR: 'Repair connection' };
  primary.textContent = label[v.phase] ?? (v.phase === 'RUNNING' || v.phase === 'QUEUED' ? 'Running...' : v.phase === 'INSERTED_UNSENT' ? 'Done' : 'Run');
  primary.disabled = !(v.phase in label) || (v.phase === 'CAPTURED' && v.operations.length === 0);
  $('wf-rebind').hidden = v.phase !== 'RETURN_STALE';
  $('wf-dismiss').hidden = !(v.capture && v.capture.captureId && !['RUNNING', 'QUEUED'].includes(v.phase));
  $('wf-repair').hidden = v.phase === 'REPAIR'; // in REPAIR it is the primary action
  // Without the one-time setup the manual recovery controls are the only way in: show them (unless the user closed the section).
  if (v.phase === 'REPAIR' && !advancedTouched) ($('advanced') as HTMLDetailsElement).open = true;
  const key = trustedMode() ? (selectedTrustTarget() ? opKey(selectedTrustTarget()!) : '') : '';
  if (key !== trustKey) { trustKey = key; input('trusted-ack').checked = false; void refreshTrust(); }
  if (trustState?.enabled && trustState.expiresAt && trustState.expiresAt <= Date.now()) { trustState.enabled=false; show('trusted-status','Consent expired. Review and approve the current scoped warning again.'); }
  if (trustedMode() && v.phase === 'CAPTURED') primary.disabled = !input('wf-coding-mode').checked || !trustState?.enabled || trustState.key !== key;
  const strictUnavailable = selectedTrustTarget()?.strictReady === false && !trustedMode() && v.phase === 'CAPTURED';
  $('strict-readiness').hidden = $('review-trust').hidden = !strictUnavailable;
  if (strictUnavailable) primary.disabled = true;

}

const sleepMs = (ms: number) => new Promise((r) => setTimeout(r, ms));
let wfInFlight = false;

interface CodingProposalView {
  executionMode?: string;
  operations?: {path:string;contentSha256?:string}[];
  testExecutionAvailable: boolean;
  proposalId: string; runId: string; digest: string; status: string; summary: string; diff: string; target: string; preimagesValid: boolean;
  actions: { action: string; result: { ok?: boolean; passed?: boolean; code?: string; state?: string; commit?: string; summary?: { tests: number; pass: number; fail: number }; evidence?: { match: boolean; changes?: { path: string }[] } } | null }[];
  result: { text: string; sha256: string; bytes: number; kind?: string } | null;
  reviewedPatch?: { projectId: string; target: string; baseHead: string; digest: string; challenge: string; expiresAt: number; state: string; eligible: boolean };
  proposalResult: { text: string; sha256: string; bytes: number; kind: 'PROPOSAL_ONLY_UNVERIFIED' } | null;
}
let codingView: CodingProposalView | undefined;
let codingAction = '';
let codingBusy = false;
let codingActionFailure: { runId: string; text: string } | undefined;
async function refreshCoding(runId: string): Promise<boolean> {
  const reply = await send({ type: 'CODING_STATUS', runId });
  if (wf?.run?.runId !== runId) return false; // discard a late response for an older task
  const data = (reply as unknown as { data?: { proposals?: CodingProposalView[]; coding?: boolean; lifecycleState?: string } }).data;
  const p = data?.proposals?.[0];
  if (!reply.ok || !p) {
    codingView = undefined; $('coding-review').hidden = !data?.coding;
    for (const id of ['reviewed-patch', 'reviewed-confirmation', 'local-commit']) $(id).hidden = true;
    if (data?.coding) {
      // A completed run without a proposal may still have a genuine immutable
      // final-text return. Insertion does not imply a validated coding proposal.
      const hasReturn = Boolean(wf?.ret) && RESULT_PHASES.includes(wf!.phase);
      $('wf-primary').hidden = !hasReturn; $('wf-copy').hidden = !hasReturn;
      show('coding-status', `Coding agent: ${data.lifecycleState}. No valid proposal is available.`);
      show('coding-detail', 'No implementation, test or commit has been authorized. Agent output is not a verified coding result.');
      show('coding-diff', ''); show('coding-result', '');
      for (const id of ['coding-primary', 'coding-reject', 'coding-copy', 'coding-copy-proposal']) $(id).hidden = true;
      $<HTMLButtonElement>('coding-commit').disabled = true;
    }
    // A stable absent coding surface is not a transient transport failure (e.g. a read-only reference operation).
    // Reconsider it when run/evidence/connection changes, rather than retrying it on every quiet notification.
    return reply.ok === true || reply.code === 'NOT_FOUND';
  }
  codingView = p; $('coding-review').hidden = false;
  const agentReturn = Boolean(wf?.ret) && RESULT_PHASES.includes(wf!.phase);
  $('wf-primary').hidden = !agentReturn; $('wf-copy').hidden = !agentReturn;
  show('coding-status', `Coding workflow: ${p.status}`);
  show('coding-diff', p.diff);
  if (p.executionMode === 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY') show('coding-status', 'Trusted local CLI proposal - UNVERIFIED; tests not run. OS confidentiality isolation is not provided.');
  const done = (action: string) => p.actions.find((a) => a.action === action)?.result;
  codingAction = p.status === 'SUBMITTED' ? 'apply' : p.status === 'APPLIED' && !done('test') ? 'test' : done('test') && !done('git') ? 'git' : done('git') && !p.result ? 'finalize' : '';
  if (p.executionMode === 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY') codingAction = '';
  const effect = ({ apply: 'Copy Proposal ends with an untested proposal, without applying changes. Approve Changes separately applies the exact patch to a disposable clone; tests and commits require separate approval.', test: 'Execute the reviewed node-test-v1 profile in MXC. Synthetic engineering acceptance only; production isolation remains unverified.', git: 'Read Git status, diff and content digests to compare actual changes with the approved proposal.', finalize: 'Seal an immutable result from the recorded apply, test and Git evidence.' } as Record<string, string>)[codingAction] ?? 'Review the recorded outcome.';
  const outcomes = p.actions.map((a) => {
    const r = a.result; if (!r) return `${a.action}: pending or uncertain; it will not be retried automatically.`;
    if (r.ok === false) return `${a.action}: refused (${r.code ?? 'unknown reason'}).`;
    if (a.action === 'test') return `Tests ${r.passed ? 'passed' : 'failed'}: ${r.summary?.pass ?? 0}/${r.summary?.tests ?? 0} assertions passed; ${r.summary?.fail ?? 0} failed.`;
    if (a.action === 'git') return `Git ${r.evidence?.match ? 'matches' : 'does not match'} the approved proposal. Changed files: ${r.evidence?.changes?.map((c) => c.path).join(', ') ?? 'see evidence'}.`;
    return `${a.action}: ${r.commit ?? r.state ?? 'recorded'}.`;
  });
  const target = p.reviewedPatch ? `Registered application project: ${p.reviewedPatch.projectId}\nTarget repository: ${p.reviewedPatch.target}` : `Target disposable clone: ${p.target}`;
  show('coding-detail', `${p.summary}\n${target}\nProposal SHA-256: ${p.digest}\nNext effect: ${effect}\n${outcomes.join('\n')}`);
  const primary = $<HTMLButtonElement>('coding-primary');
  primary.hidden = !codingAction; primary.disabled = codingBusy || (codingAction === 'apply' && !p.preimagesValid) || (codingAction === 'test' && !p.testExecutionAvailable) || p.actions.some((a) => a.result === null);
  primary.textContent = ({ apply: 'Approve Changes', test: 'Authorize Tests (node-test-v1)', git: 'Authorize Git Evidence', finalize: 'Review Result' } as Record<string, string>)[codingAction] ?? '';
  if (codingAction === 'test' && !p.testExecutionAvailable) show('coding-status', 'Tests blocked: production MXC security verification is incomplete (native capability review and off-host UDP). No test process will be launched.');
  $('coding-reject').hidden = p.status !== 'SUBMITTED';
  $<HTMLButtonElement>('coding-commit').disabled = codingBusy || done('test')?.passed !== true || done('git')?.evidence?.match !== true || !!p.result || p.status === 'COMMITTED';
  $('coding-copy').hidden = !p.result; show('coding-result', p.result?.text ?? '');
  $('coding-copy-proposal').hidden = p.status !== 'SUBMITTED' && !p.proposalResult;
  $<HTMLButtonElement>('coding-copy-proposal').disabled = codingBusy || (!p.proposalResult && !p.preimagesValid);
  if (p.proposalResult && !p.result) { show('coding-status', 'Proposal only — UNVERIFIED. No changes applied, tests run or commit created.'); show('coding-result', p.proposalResult.text); }
  const review = p.reviewedPatch;
  $('reviewed-patch').hidden = !review;
  if (review) {
    show('reviewed-scope', `Separate reviewed-patch transaction: ${review.state}\nProject: ${review.projectId}\nTarget: ${review.target}\nExpected HEAD: ${review.baseHead}\nExact proposal: ${p.proposalId}\nSHA-256: ${review.digest}\nApproval scope: APPLY + GIT_READ only. NOT TESTED. NOT COMMITTED.`);
    $<HTMLButtonElement>('reviewed-apply').disabled = codingBusy || !review.eligible;
    if (!review.eligible) $('reviewed-confirmation').hidden = true;
    if (review.state !== 'APPROVAL_REQUIRED') show('coding-status', `Reviewed patch: ${review.state}. No tests or commit.`);
    // Never parse model-controlled source using text delimiters: source comments may contain them.
    // Before application the daemon supplies the exact live-preimage diff; afterward retain the full immutable proposal.
    if (p.proposalResult && !p.preimagesValid) show('coding-diff', p.proposalResult.text);
  }
  if (p.result?.kind === 'APPLIED_UNTESTED_RESULT') show('coding-status', 'APPLIED — NOT TESTED — NOT COMMITTED. Independent Git verification matched.');
  $('local-commit').hidden=p.result?.kind!=='APPLIED_UNTESTED_RESULT';
  if(p.result?.kind==='COMMITTED_UNTESTED_RESULT')show('coding-status','COMMITTED — NOT TESTED — LOCAL ONLY');
  const commitAction=p.actions.find(a=>a.action==='reviewed_commit');
  $<HTMLButtonElement>('local-commit-review').disabled=codingBusy||!!commitAction;
  if(commitAction)$('local-commit-confirm').hidden=true;
  if(commitAction&&p.result?.kind!=='COMMITTED_UNTESTED_RESULT')show('coding-status',commitAction.result===null||commitAction.result.ok===true?'COMMIT_UNRESOLVED — verified committed result unavailable.':`Commit ${commitAction.result.state??'COMMIT_REFUSED'}: ${commitAction.result.code??'inspect durable evidence'}`);
  if (codingActionFailure?.runId === p.runId) show('coding-status', codingActionFailure.text);
  return true;
}
async function actCoding(action: string): Promise<void> {
  const p = codingView; if (!p || codingBusy) return;
  const activation = navigator.userActivation.isActive; codingBusy = true;
  codingActionFailure = undefined;
  try {
    const r = await send({ type: 'CODING_ACTION', runId: p.runId, proposalId: p.proposalId, digest: p.digest, action, userActivation: activation });
    if (!r.ok) codingActionFailure = { runId: p.runId, text: failureText(r) };
    await refreshCoding(p.runId);
  } finally { codingBusy = false; if (codingView) await refreshCoding(codingView.runId); }
}
$('coding-primary').addEventListener('click', () => { if (codingAction) void actCoding(codingAction); });
$('coding-reject').addEventListener('click', () => { void actCoding('reject'); });
$('coding-commit').addEventListener('click', () => { void actCoding('commit'); });
$('reviewed-apply').addEventListener('click', () => { $('reviewed-confirmation').hidden = false; });
async function reviewedPatchAction(action: 'apply' | 'cancel', activation: boolean): Promise<void> {
  const p = codingView, r = p?.reviewedPatch; if (!p || !r || codingBusy || !activation) return;
  codingBusy = true; $('reviewed-confirmation').hidden = true;
  show('coding-status', action === 'apply' ? 'Application in progress — verifying approval and Git state.' : 'Cancelling application.');
  $<HTMLButtonElement>('reviewed-apply').disabled = true;
  try {
    const response = await send({ type: 'REVIEWED_PATCH', runId: p.runId, proposalId: p.proposalId, projectId: r.projectId, digest: p.digest, baseHead: r.baseHead, challenge: r.challenge, action, userActivation: activation });
    if (!response.ok) codingActionFailure = { runId: p.runId, text: failureText(response) };
    else {
      const data = (response as unknown as { data?: { result?: { ok: boolean; code?: string } } }).data;
      if (data?.result?.ok === false) codingActionFailure = { runId: p.runId, text: `Application refused or unresolved: ${data.result.code}. No successful result is claimed.` };
    }
  } finally { codingBusy = false; await refreshCoding(p.runId); }
}
$('reviewed-confirm').addEventListener('click', () => { void reviewedPatchAction('apply', navigator.userActivation.isActive); });
$('reviewed-cancel').addEventListener('click', () => { void reviewedPatchAction('cancel', navigator.userActivation.isActive); });
let commitReceipt: {challenge:string;message:string;proposalId:string}|undefined;
$('local-commit-review').addEventListener('click',()=>{
  const p=codingView;if(!p||codingBusy)return;const message=$<HTMLTextAreaElement>('local-commit-message').value,activation=navigator.userActivation.isActive;
  commitReceipt=undefined;$('local-commit-confirm').hidden=true;
  void send({type:'REVIEWED_COMMIT',runId:p.runId,proposalId:p.proposalId,message,challenge:'0'.repeat(64),review:true,userActivation:activation}).then(r=>{
    const result=(r as unknown as {data?:{result?:{challenge:string;message:string;target:string;parent:string;branch:string;identity:string}}}).data?.result;
    if(!r.ok||!result){show('local-commit-scope','COMMIT_REFUSED: review unavailable.');return;}
    commitReceipt={challenge:result.challenge,message:result.message,proposalId:p.proposalId};show('local-commit-scope',`Target: ${result.target}\nBranch: ${result.branch}\nExpected HEAD: ${result.parent}\nApproved files: ${p.operations?.map(o=>o.path+' '+(o.contentSha256??'')).join('\n')??'see exact proposal'}\nIdentity: ${result.identity}\nMessage: ${result.message}\nSeparate COMMIT authority. NOT TESTED. LOCAL ONLY.`);$('local-commit-confirm').hidden=false;
  });
});
$('local-commit-confirm').addEventListener('click',()=>{
  const p=codingView,r=commitReceipt;if(!p||!r||p.proposalId!==r.proposalId||$<HTMLTextAreaElement>('local-commit-message').value.trim()!==r.message)return;
  const activation=navigator.userActivation.isActive;commitReceipt=undefined;codingBusy=true;$('local-commit-confirm').hidden=true;show('coding-status','COMMIT_IN_PROGRESS — local only, not tested.');
  void send({type:'REVIEWED_COMMIT',runId:p.runId,proposalId:p.proposalId,message:r.message,challenge:r.challenge,review:false,userActivation:activation}).then(async response=>{if(!response.ok)show('local-commit-scope','COMMIT_UNRESOLVED or refused; inspect durable status.');codingBusy=false;await refreshCoding(p.runId);});
});
$('coding-copy-proposal').addEventListener('click', () => {
  const p = codingView; if (!p || codingBusy) return;
  const activation = navigator.userActivation.isActive;
  const raw = (async () => {
    if (!p.proposalResult) {
      const sealed = await send({ type: 'CODING_ACTION', runId: p.runId, proposalId: p.proposalId, digest: p.digest, action: 'proposal', userActivation: activation });
      if (!sealed.ok) throw new Error('Proposal unavailable');
    }
    const r = await send({ type: 'CODING_STATUS', runId: p.runId });
    const result = (r as unknown as { data?: { proposals?: CodingProposalView[] } }).data?.proposals?.find(v => v.proposalId === p.proposalId)?.proposalResult;
    if (!r.ok || !result || result.kind !== 'PROPOSAL_ONLY_UNVERIFIED' || await sha256Hex(result.text) !== result.sha256 || new TextEncoder().encode(result.text).length !== result.bytes) throw new Error('Proposal integrity failed');
    return new Blob([result.text], { type: 'text/plain' });
  })();
  void writePlainClipboard(raw).then(() => refreshCoding(p.runId).then(() => show('coding-status', 'Copied raw proposal — UNVERIFIED; no tests or commit.')), () => show('coding-status', 'Copy failed; the proposal remains available.'));
});
$('coding-copy').addEventListener('click', () => {
  const p = codingView; if (!p?.result) return;
  const verified = send({ type: 'CODING_STATUS', runId: p.runId }).then(async (r) => {
    const data = (r as unknown as { data?: { proposals?: CodingProposalView[] } }).data;
    const result = data?.proposals?.find((v) => v.proposalId === p.proposalId)?.result;
    if (!r.ok || !result || await sha256Hex(result.text) !== result.sha256 || new TextEncoder().encode(result.text).length !== result.bytes) throw new Error('Immutable result unavailable or altered');
    return new Blob([result.text], { type: 'text/plain' });
  });
  void writePlainClipboard(verified).then(() => show('coding-status', p.result?.kind === 'COMMITTED_UNTESTED_RESULT' ? 'Copied raw result - COMMITTED, NOT TESTED, LOCAL ONLY.' : p.result?.kind === 'APPLIED_UNTESTED_RESULT' ? 'Copied raw result — APPLIED, Git verified, NOT TESTED, NOT COMMITTED.' : 'Copied verified raw result.'), () => show('coding-status', 'Copy failed; the immutable result remains available.'));
});
async function writePlainClipboard(blob: Promise<Blob>): Promise<void> {
  await navigator.clipboard.write([new ClipboardItem({ 'text/plain': blob })]);
}

let codingRefreshKey='';
async function workflowLoop(): Promise<void> {
  for (;;) {
    const r = await send({ type: 'GET_WORKFLOW', sinceVersion: wfVersion, waitMs: wfVersion < 0 ? 0 : center?.runs.some(run=>run.cancellable) ? 2000 : 20000 });
    const v = (r as unknown as { view?: WfView }).view;
    // Share the existing status loop and preserve compact idle renewals when no installed tools are registered.
    if(centerLastOk&&Date.now()-centerLastOk>10000)centerConnection(true,'NOT_VERIFIED');
    if(center?.tools.length||!r.ok||(v&&v.version!==wfVersion))void refreshCenter();
    if (r.ok && v) { wfVersion = v.version; if (!wfInFlight) { renderWorkflow(v); const key=v.run?`${v.run.runId}:${v.run.lifecycleState}:${v.activity?.cursor.split(':')[2]??''}:${v.connection}`:''; if(!v.run || v.connection==='REPAIR')codingRefreshKey=''; else if(key!==codingRefreshKey){if(await refreshCoding(v.run.runId))codingRefreshKey=key;} } }
    else { show('wf-status', 'The extension service worker is not answering.'); show('wf-detail', failureText(r)); wfVersion = -1; await sleepMs(3000); }
  }
}



const WF_BUTTONS = ['wf-primary', 'wf-rebind', 'wf-capture', 'wf-paste', 'wf-dismiss', 'wf-repair'];

async function wfAct(message: Record<string, unknown>): Promise<WorkerReply | undefined> {
  if (wfInFlight) return undefined;
  wfInFlight = true;
  const approvedText = editor().value;
  editor().disabled = true;
  for (const b of WF_BUTTONS) $<HTMLButtonElement>(b).disabled = true;
  let reply: WorkerReply | undefined;
  try {
    if (['RUN','RUN_CODING','RUN_TRUSTED_CODING'].includes(String(message.type))) {
      const verified = await send({type:'SET_TASK',captureId:message.captureId,text:approvedText,sha256:await sha256Hex(approvedText),userActivation:message.userActivation});
      if (!verified.ok || !verified.view?.captureId || editor().value !== approvedText) {
        actionFailure = verified.ok ? {ok:false,code:'READBACK_MISMATCH'} : verified;
        show('task-fidelity','Fidelity verification failed. Nothing dispatched. Correct or recapture the task.');
        return actionFailure;
      }
      message = {...message,captureId:verified.view.captureId};
      show('task-fidelity','Verified: exact approved UTF-8 bytes stored and read back before dispatch.');
    }
    reply = await send(message);
    show('result', describe(reply));
    // SW-065: the failure is KEPT (rendered on every refresh until the next successful action). Before, the re-render below erased it at once, so
    // the code, Detail and correlation id of a failed Insert Draft survived only in the one-line status at the bottom of the panel.
    actionFailure = reply.ok ? undefined : reply;
    const r = await send({ type: 'GET_WORKFLOW', sinceVersion: -1, waitMs: 0 });
    const v = (r as unknown as { view?: WfView }).view;
    if (r.ok && v) wfVersion = v.version;
    if (r.ok && v) wf = v;
  } finally {
    wfInFlight = false;
    for (const b of WF_BUTTONS) $<HTMLButtonElement>(b).disabled = false;
    if (wf) renderWorkflow(wf); // also restores the primary button's own enabled state
  }
  return reply;
}

$('wf-primary').addEventListener('click', () => {
  const v = wf;
  if (!v) return;
  const activation = navigator.userActivation.isActive;
  if (v.phase === 'CAPTURED' && v.capture) {
    const o = v.operations.find((x) => opKey(x) === $<HTMLSelectElement>('wf-op').value);
    if (!o) { show('wf-detail', formatFailure(describeFailure({ operation: OPERATION_LABELS.RUN, code: 'OPERATION_NOT_SELECTED', component: 'PANEL' }))); return; }
    void wfAct({ type: input('wf-coding-mode').checked ? (trustedMode() ? 'RUN_TRUSTED_CODING' : 'RUN_CODING') : 'RUN', captureId: v.capture.captureId, projectId: o.projectId, pluginId: o.pluginId, operationId: o.operationId, userActivation: activation });
  } else if ((v.phase === 'RETURN_READY' || v.phase === 'INSERT_FAILED') && v.ret) {
    void wfAct({ type: 'INSERT_RETURN', returnId: v.ret.returnId, userActivation: activation });
  } else if (v.phase === 'REPAIR') {
    void wfAct({ type: 'REPAIR' });
  }
});

$('wf-op').addEventListener('change', () => {
  trustState = undefined; trustKey = 'changed'; if (wf) renderWorkflow(wf);
  const o = wf?.operations.find((x) => opKey(x) === $<HTMLSelectElement>('wf-op').value);
  if (o) void send({ type: 'SET_DEFAULT', projectId: o.projectId, pluginId: o.pluginId, operationId: o.operationId });
});

$('wf-rebind').addEventListener('click', () => {
  const activation = navigator.userActivation.isActive;
  void (async () => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (wf?.ret) await wfAct({ type: 'REBIND_RETURN', returnId: wf.ret.returnId, tabId: typeof tab?.id === 'number' ? tab.id : -1, userActivation: activation });
  })();
});

$('wf-capture').addEventListener('click', () => {
  // Fallback second click: captures from the active tab (the toolbar icon must have been clicked on it, which is what grants access).
  const activation = navigator.userActivation.isActive;
  void (async () => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    await wfAct({ type: 'CAPTURE', tabId: typeof tab?.id === 'number' ? tab.id : -1, userActivation: activation });
  })();
});

$('wf-dismiss').addEventListener('click', () => { if (wf?.capture?.captureId) void wfAct({ type: 'DISMISS', captureId: wf.capture.captureId }); });
$('wf-repair').addEventListener('click', () => { void wfAct({ type: 'REPAIR' }); });

// ---------------------------------------------------------------------------------------------------------------------------------------------
// SW-065 Copy Result. One direct click = one clipboard WRITE of the exact immutable result, which the worker re-fetches and digest-checks first. The panel
// never READS the clipboard. The write is issued synchronously inside the click (a ClipboardItem whose content is the pending verified text), so the
// click's user activation covers it even though the verification is asynchronous. Nothing is inserted into any page and nothing is sent: the receipt
// says COPIED_TO_CLIPBOARD and only that. A refusal or failure leaves the result, Insert Draft and Copy Result exactly as they were.
// ---------------------------------------------------------------------------------------------------------------------------------------------

const sha256Hex = async (s: string): Promise<string> => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, '0')).join('');
const isWindows = (): boolean => /^Win/i.test(navigator.platform);

function copyFailed(returnId: string, code: string, operationNote?: string, workerReply?: WorkerReply): void {
  const text = workerReply && !workerReply.ok ? failureText(workerReply)
    : formatFailure(describeFailure({ operation: OPERATION_LABELS.COPY_RETURN, code, component: 'PANEL', ...(operationNote ? { note: operationNote } : {}) }));
  plog('WARN', 'COPY_RETURN', workerReply && !workerReply.ok ? String(workerReply.code) : code, workerReply?.diag?.correlationId);
  // kept like a receipt, so the next refresh does not erase it; the success count is preserved
  copyReceipts.set(returnId, { line: `${text}\nThe result is unchanged: Insert Draft and Copy Result are still available, and nothing was sent.`, count: copyReceipts.get(returnId)?.count ?? 0 });
}

$('wf-copy').addEventListener('click', () => {
  const v = wf;
  if (!v?.ret || copyInFlight) return;
  const returnId = v.ret.returnId;
  const activation = navigator.userActivation.isActive;
  copyInFlight = true;
  $<HTMLButtonElement>('wf-copy').disabled = true;
  show('wf-copy-status', 'Copying...');
  let released: WorkerReply | undefined;
  const verified: Promise<{ text: string; sha256: string; bytes: number }> = send({ type: 'COPY_RETURN', returnId, userActivation: activation }).then(async (r) => {
    released = r;
    if (!r.ok || r.type !== 'RETURN_TEXT' || r.returnId !== returnId || typeof r.text !== 'string' || typeof r.sha256 !== 'string') throw new Error('NOT_RELEASED');
    if (r.text.length === 0) throw new Error('EMPTY_RESULT'); // the daemon never serves an empty return; refuse rather than clear the user's clipboard
    if ((await sha256Hex(r.text)) !== r.sha256) throw new Error('DIGEST_MISMATCH'); // defence in depth: the bytes written are the bytes the daemon pinned
    return { text: r.text, sha256: r.sha256, bytes: new TextEncoder().encode(r.text).length };
  });
  let write: Promise<void>;
  try {
    if (typeof ClipboardItem === 'undefined' || typeof navigator.clipboard?.write !== 'function') throw new Error('UNAVAILABLE');
    const blob = verified.then((x) => new Blob([x.text], { type: 'text/plain' }));
    blob.catch(() => undefined); // the outcome is reported below; a write the browser refused early must not leave an unhandled rejection
    write = writePlainClipboard(blob);
  } catch {
    write = Promise.reject(new DOMException('no clipboard write', 'NotSupportedError'));
  }
  void (async () => {
    let wrote = false; let writeError = '';
    try { await write; wrote = true; } catch (e) { writeError = (e as { name?: string } | null)?.name ?? 'Error'; }
    let x: { text: string; sha256: string; bytes: number } | undefined; let verifyError = '';
    try { x = await verified; } catch (e) { verifyError = (e as Error).message; }
    try {
      if (wrote && x) {
        const now = new Date().toLocaleTimeString();
        const crlf = isWindows() && x.text.includes('\n') ? ' Windows stores the line breaks as CRLF; pasting into the browser turns them back into line breaks.' : '';
        const prev = copyReceipts.get(returnId);
        copyReceipts.set(returnId, {
          line: `COPIED_TO_CLIPBOARD ${x.bytes} bytes sha256 ${x.sha256.slice(0, 12)}... at ${now}. Nothing was inserted or sent: click into the conversation's message box, press Ctrl+V, review it, then send it yourself.${crlf}`,
          count: (prev?.count ?? 0) + 1,
        });
        plog('INFO', 'COPY_RETURN', 'COPIED_TO_CLIPBOARD', released?.diag?.correlationId, { bytes: x.bytes });
      } else if (verifyError === 'NOT_RELEASED') copyFailed(returnId, 'COPY_REFUSED', undefined, released);
      else if (verifyError === 'EMPTY_RESULT') copyFailed(returnId, 'RETURN_NOT_AVAILABLE', 'EMPTY_RESULT_NOTHING_COPIED');
      else if (verifyError === 'DIGEST_MISMATCH') copyFailed(returnId, 'RETURN_CHANGED', 'PANEL_DIGEST_MISMATCH_NOTHING_COPIED');
      else if (writeError === 'NotSupportedError') copyFailed(returnId, 'CLIPBOARD_UNAVAILABLE');
      else copyFailed(returnId, 'CLIPBOARD_WRITE_DENIED', `BROWSER_ERROR=${writeError.replace(/[^A-Za-z]/g, '').toUpperCase().slice(0, 40) || 'UNKNOWN'}`);
    } finally {
      copyInFlight = false;
      $<HTMLButtonElement>('wf-copy').disabled = false;
      if (wf) renderWorkflow(wf); // shows the receipt or the failure just recorded
    }
  })();
});

/** Manual fallback that needs no permission at all: select the read-only preview so the user can press Ctrl+C themselves. */
$('wf-select').addEventListener('click', () => {
  const sel = window.getSelection();
  if (!sel) return;
  const range = document.createRange();
  range.selectNodeContents($('wf-text'));
  sel.removeAllRanges();
  sel.addRange(range);
  // measured in Chromium (SW-065): a selection's text leaves out a FINAL line break of the <pre>, so this fallback is not byte-exact for such a result
  const trailing = /\n$/.test($('wf-text').textContent ?? '') ? ' A selection leaves out the final line break; Copy Result is byte-exact.' : '';
  show('wf-copy-status', `The result text is selected. Press Ctrl+C to copy it yourself.${trailing}`);
});

// ---------------------------------------------------------------------------------------------------------------------------------------------
// SW-065 explicit paste input. The extension never reads the clipboard: the ONLY input is the paste event the user causes in this one box (Ctrl+V or
// the context menu). Typing and dropping are refused, so what is used is exactly what was pasted. The plain-text flavor is used verbatim except that
// Windows CRLF/CR line breaks become LF (the Windows clipboard adds CR to text a page wrote with LF); an HTML flavor is never parsed or used.
// ---------------------------------------------------------------------------------------------------------------------------------------------

const PASTE_MAX_BYTES = 32768;
const pasteBox = $<HTMLTextAreaElement>('wf-paste-box');
const pasteFailed = (code: string): void => {
  plog('WARN', 'CAPTURE_PASTED', code);
  show('wf-paste-status', formatFailure(describeFailure({ operation: OPERATION_LABELS.CAPTURE_PASTED, code, component: 'PANEL' })));
};

$('wf-paste').addEventListener('click', () => {
  $('wf-paste-area').hidden = false;
  pasteBox.value = '';
  show('wf-paste-status', '');
  pasteBox.focus();
});
$('wf-paste-cancel').addEventListener('click', () => { $('wf-paste-area').hidden = true; pasteBox.value = ''; show('wf-paste-status', ''); });
pasteBox.addEventListener('beforeinput', (e) => { if (e.inputType !== 'insertFromPaste') e.preventDefault(); });
pasteBox.addEventListener('drop', (e) => { e.preventDefault(); });
pasteBox.addEventListener('paste', (e) => {
  e.preventDefault(); // nothing lands in the box; the panel takes the plain-text flavor itself
  const activation = navigator.userActivation.isActive;
  const dt = e.clipboardData;
  const types = dt ? Array.from(dt.types) : [];
  if (!dt || types.length === 0) { pasteFailed('PASTE_EMPTY'); return; }
  if (!types.includes('text/plain')) { pasteFailed('PASTE_NO_PLAIN_TEXT'); return; }
  const raw = dt.getData('text/plain');
  if (raw.trim().length === 0) { pasteFailed('PASTE_EMPTY'); return; }
  const text = raw.replace(/\r\n?/g, '\n');
  if (new TextEncoder().encode(text).length > PASTE_MAX_BYTES) { pasteFailed('PASTE_TOO_LARGE'); return; }
  pasteInfo = {
    text, crToLf: (raw.match(/\r\n?/g) ?? []).length, html: types.includes('text/html'),
    markdownHint: /(^|\n)(#{1,6} |```|~~~|[-*+] |\d+\. |> )|\*\*[^*\n]+\*\*|`[^`\n]+`|\[[^\]\n]+\]\([^)\n]+\)/.test(text),
  };
  void (async () => {
    // The conversation tab the user clicked the toolbar icon on (that click is what grants access); the worker re-validates it.
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const r = await wfAct({ type: 'CAPTURE_PASTED', tabId: typeof tab?.id === 'number' ? tab.id : -1, text, lineEndingsNormalized: pasteInfo.crToLf, userActivation: activation });
    if (r?.ok) { $('wf-paste-area').hidden = true; show('wf-paste-status', ''); }
    else if (r) show('wf-paste-status', failureText(r));
  })();
});

try {
  const mf = chrome.runtime.getManifest() as { version: string; version_name?: string };
  show('wf-build', `Extension ${mf.version_name ?? mf.version}`);
} catch { /* not available */ }

void workflowLoop();

/** SW-097: diagnostics is a reversible inline view; it never owns task/run state. */
function activityLines(v: WfView): string[] {
  const a=v.activity;
  if (!a) return ['Backend evidence unavailable. No process activity is inferred.'];
  const stale=v.daemonHealth ? v.daemonHealth.activityFreshness==='STALE' : v.connection==='REPAIR';
  const needle=$<HTMLInputElement>('activity-search').value.toLowerCase();
  return [a.truncated ? 'HISTORY_TRUNCATED: bounded recent events; older source records remain subject to retention.' : 'Durable event replay; process output is untrusted text, never task status.',
    ...a.events.map(e=>`${e.ts} ${e.severity} ${e.component} ${stale?'STALE':e.status} ${e.runId} ${e.id} ${e.kind}: ${e.summary}`).filter(l=>l.toLowerCase().includes(needle))];
}
function renderActivity(v:WfView):void {
  show('activity-health',v.daemonHealth?.state==='RECONNECTING'?'Reconnecting to the daemon; retained evidence is STALE.':v.connection==='REPAIR' ? 'Daemon disconnected / recovering. Retained evidence is STALE.' : 'Daemon connected - authenticated; health observed.');
  const a=v.activity, op=selectedTrustTarget();
  const elapsed=a ? Math.max(0,Math.floor((Date.parse(a.collectedAt)-Date.parse(a.startedAt))/1000)) : null;
  const process=describeObservedProcess(a?.events??[],v.run?.lifecycleState);
  show('activity-current',`${op?.projectLabel ?? (op ? friendly(op.projectId) : 'Select a project')} / ${op?.agentLabel ?? (op ? friendly(op.pluginId) : 'Select an agent')}\n${v.phase}${elapsed!==null ? ` - ${elapsed}s at last observation` : ''}\nProcess: ${process.text} (${v.daemonHealth?.activityFreshness==='STALE'?'STALE':process.evidence})`);
  show('activity-console',activityLines(v).join('\n'));
}
$('activity-search').addEventListener('input',()=>{if(wf)renderActivity(wf);});
let diagnosticOpen=false;
let diagnosticGeneration=0;
$('diag-btn').addEventListener('click',()=>{
  diagnosticOpen=!diagnosticOpen;
  $('diagnostics').hidden=!diagnosticOpen;
  $('diag-btn').setAttribute('aria-expanded',String(diagnosticOpen));
  show('diag-btn',diagnosticOpen?'Hide diagnostics':'Show diagnostics');
  const generation=++diagnosticGeneration;
  if(diagnosticOpen) void send({type:'GET_DIAGNOSTICS'}).then(r=>{
    if(generation!==diagnosticGeneration)return;
    show('diag-out',r.ok && typeof r.text==='string' ? r.text : failureText(r));
    if(wf)renderActivity(wf);
  });
});
let diagCopyBusy=false;
$('copy-diagnostics').addEventListener('click',()=>{
  if(diagCopyBusy)return;
  diagCopyBusy=true;
  $<HTMLButtonElement>('copy-diagnostics').disabled=true;
  let reportFailure: string | undefined;
  const report=send({type:'GET_DIAGNOSTICS'}).then(async r=>{
    if(!r.ok || typeof r.text!=='string')throw new Error('DIAGNOSTICS_UNAVAILABLE');
    const text=r.text;
    if(new TextEncoder().encode(text).length>48000)throw new Error('DIAGNOSTICS_TOO_LARGE');
    const hash=await sha256Hex(text);
    const blob=new Blob([text],{type:'text/plain'});
    if(await sha256Hex(await blob.text())!==hash)throw new Error('DIAGNOSTICS_READBACK_MISMATCH');
    show('diag-out',text);
    return blob;
  }).catch((e:unknown)=>{ reportFailure=(e as {message?:string}).message; throw e; });
  void writePlainClipboard(report).then(()=>show('diag-copy-status','Copied exact sanitized diagnostics. Retained offline data is labeled STALE.'),(e:unknown)=>{ const err=e as {message?:string;name?:string}; const failure=reportFailure ?? err.message; const reason=failure==='DIAGNOSTICS_TOO_LARGE'?'Diagnostic report exceeds the size limit.':failure==='DIAGNOSTICS_UNAVAILABLE'?'Diagnostic data is unavailable.':failure==='DIAGNOSTICS_READBACK_MISMATCH'?'Diagnostic report integrity failed.':err.name==='NotAllowedError'?'Clipboard permission was denied.':'Clipboard unavailable or write failed.'; show('diag-copy-status',`Copy diagnostics failed. ${reason} Nothing is claimed copied.`); }).finally(()=>{diagCopyBusy=false;$<HTMLButtonElement>('copy-diagnostics').disabled=false;});
});

// Registration controls use the existing authenticated worker. Documentation is never HTML.
interface ConnectedTool {toolId:string;installedVersion:string;state:string;identity:string;qualification:string;enabled:boolean;projectId:string;refusal:string;documentation:string[];operations:{operationId:string;effectClass:string;qualification:string}[]}
async function connectedTools(action='list',toolId?:string){
  const reply=await send({type:'CONNECTED_TOOLS',action,toolId,userActivation:action!=='list'});
  if(!reply.ok){$('tools-refusal').textContent=reply.code??'REGISTRATION_REFUSED';return;}
  const data=(reply as WorkerReply & {data?:{tools:ConnectedTool[]}}).data;
  if(!data||!Array.isArray(data.tools))return;
  $('tools-list').textContent=data.tools.length?'':'No registered tools.';
  for(const tool of data.tools){const row=document.createElement('div');
    const text=document.createElement('pre');text.textContent=`${tool.toolId} ${tool.installedVersion} ? ${tool.state} / ${tool.identity}\n${tool.qualification}; ${tool.enabled?'enabled, exact consent still required':'disabled'}\nDocumentation: ${tool.documentation.join(', ')}\n${tool.operations.map(o=>`${o.operationId}: ${o.effectClass} / ${o.qualification}`).join('\n')}\n${tool.refusal}`;row.append(text);
    for(const action of ['review','disable','revoke','enable']){const button=document.createElement('button');button.type='button';button.textContent=action;button.disabled=tool.state==='REVOKED';button.addEventListener('click',()=>void connectedTools(action,tool.toolId));row.append(button);}
    $('tools-list').append(row);
  }
  $('tools-refusal').textContent='Trusted CLI execution is NOT_ISOLATED. Enablement alone grants no execution authority.';
  await trustedCliReview(data.tools);
  void refreshCenter();
}
$('tools-refresh').addEventListener('click',()=>void connectedTools());

$('tools-discover').addEventListener('click',()=>void connectedTools('discover'));

interface TrustedReview {warning:string;warningVersion:'trusted-installed-cli-caller-v1';principals:{principalId:string;label?:string}[];pending:{runId:string;principalId:string;projectId:string;toolId:string;operationId:string;fingerprint:string;arguments:unknown}[]}
async function trustedCliReview(tools:ConnectedTool[]){
  const response=await send({type:'TRUSTED_CLI_REVIEW',review:{schemaVersion:1,action:'list'},userActivation:false});
  const host=$('tools-trusted');host.textContent='';if(!response.ok)return;
  const data=(response as WorkerReply&{data?:TrustedReview}).data;if(!data||!Array.isArray(data.principals)||!Array.isArray(data.pending))return;
  const warning=document.createElement('p');warning.textContent=data.warning;host.append(warning);
  const selection=document.createElement('select');selection.setAttribute('aria-label','Execution principal for exact CLI consent');
  for(const p of data.principals){const opt=document.createElement('option');opt.value=p.principalId;opt.textContent=p.label?`${p.label} (${p.principalId})`:p.principalId;selection.append(opt);}host.append(selection);
  const label=document.createElement('label'),ack=document.createElement('input');ack.type='checkbox';label.append(ack,document.createTextNode('I understand the caller-token privileges and approve only the exact operation shown. Consent expires in ten minutes.'));host.append(label);
  for(const tool of tools){
    const button=document.createElement('button');button.type='button';button.textContent=`Qualify reviewed native witness: ${tool.toolId}`;button.disabled=tool.state!=='REVIEWED'||tool.qualification==='QUALIFIED';
    button.addEventListener('click',async()=>{if(!ack.checked)return;const reply=await send({type:'TRUSTED_CLI_REVIEW',userActivation:true,review:{schemaVersion:1,action:'qualify',toolId:tool.toolId,warningVersion:data.warningVersion,acknowledged:true}});$('tools-refusal').textContent=reply.ok?'Native qualification recorded; enable and grant exact consent separately.':reply.code??'REGISTRATION_REFUSED';ack.checked=false;await connectedTools();});host.append(button);
  }
  for(const tool of tools)for(const op of tool.operations){
    const button=document.createElement('button');button.type='button';button.textContent=`Consent ${op.effectClass==='read'?'READ':'ACTION'}: ${tool.projectId} / ${op.operationId}`;
    button.disabled=!tool.enabled||op.qualification!=='QUALIFIED'||!data.principals.length;
    button.addEventListener('click',async()=>{if(!ack.checked){$('tools-refusal').textContent='Review and acknowledge the trusted execution warning.';return;}
      const reply=await send({type:'TRUSTED_CLI_REVIEW',userActivation:true,review:{schemaVersion:1,action:'consent',principalId:selection.value,toolId:tool.toolId,operationId:op.operationId,effectClass:op.effectClass,warningVersion:data.warningVersion,acknowledged:true}});
      $('tools-refusal').textContent=reply.ok?'Exact operation consent recorded. ACTION still requires one-time run approval.':reply.code??'REGISTRATION_REFUSED';ack.checked=false;
    });host.append(button);
  }
  for(const run of data.pending){const row=document.createElement('div'),text=document.createElement('pre');text.textContent=`Pending ACTION ${run.runId}\n${run.principalId} / ${run.projectId} / ${run.toolId} / ${run.operationId}\nArguments: ${JSON.stringify(run.arguments)}\nFingerprint: ${run.fingerprint}`;row.append(text);
    const button=document.createElement('button');button.type='button';button.textContent='Approve this exact ACTION once';button.addEventListener('click',async()=>{if(!ack.checked)return;
      const reply=await send({type:'TRUSTED_CLI_REVIEW',userActivation:true,review:{schemaVersion:1,action:'approve-action',principalId:run.principalId,runId:run.runId,fingerprint:run.fingerprint,acknowledged:true}});$('tools-refusal').textContent=reply.ok?'Approved and queued. Repeat the authenticated ACTION request to launch.':reply.code??'REGISTRATION_REFUSED';ack.checked=false;await trustedCliReview(tools);
    });row.append(button);host.append(row);
  }
}

// One command-center snapshot over the existing authenticated service; no credential reaches this view.
interface CenterTool extends Omit<ConnectedTool,'operations'> {operations:(ConnectedTool['operations'][number]&{inputSchema:{properties:Record<string,{type:string;const?:string|number|boolean;maxLength?:number;description?:string}>;required:string[]}})[]}
interface CenterRun {runId:string;principalId:string;access:string;projectId:string;toolId:string;operationId:string;state:string;createdAt:string;updatedAt:string;startedAt:string|null;completedAt:string|null;events:{state:string;occurredAt:string}[];cancellable:boolean;resultAvailable:boolean;error:string|null}
interface CenterPermission {grantId:string|null;principalId:string;projectId:string;toolId:string;operationId:string;classification:string;status:string;expiresAt:string|null;tier:string;trustedConsent:boolean}
interface CenterSnapshot {observedAt:string;principalId:string;localAuthorization:string;connection:{gateway:string;gatewayEvidence?:string;tunnel:string|{state:string;delivery:string;poll:string};delivery:string;oauth:string};projects:{projectId:string;availability:string;authorization:string}[];selectedProject:string|null;tools:CenterTool[];permissions:CenterPermission[];runs:CenterRun[]}
let center:CenterSnapshot|undefined,centerBusy=false,centerMutation=false,centerLastOk=0,centerToolSignature='',centerRequestId:string|undefined,centerRequestPayload='';
const centerSelect=(id:string)=>$<HTMLSelectElement>(id);
async function centerCall(request:Record<string,unknown>,activation=false){return send({type:'COMMAND_CENTER',request:{schemaVersion:1,...request},userActivation:activation});}
function fillCenterSelect(id:string,items:{value:string;label:string}[],preferred?:string|null){const el=centerSelect(id),old=preferred??el.value;el.replaceChildren();for(const item of items){const option=document.createElement('option');option.value=item.value;option.textContent=item.label;el.append(option);}if(items.some(i=>i.value===old))el.value=old;el.disabled=!items.length;}
function centerOperation(){return center?.tools.filter(t=>t.projectId===centerSelect('center-project').value).flatMap(tool=>tool.operations.map(operation=>({tool,operation}))).find(v=>`${v.tool.toolId}/${v.operation.operationId}`===centerSelect('center-operation').value);}
function renderCenterOperations(){
  if(!center)return;const project=centerSelect('center-project').value;
  fillCenterSelect('center-operation',center.tools.filter(t=>t.projectId===project).flatMap(t=>t.operations.map(o=>({value:`${t.toolId}/${o.operationId}`,label:`${t.toolId} / ${o.operationId} (${o.effectClass==='read'?'READ':'ACTION'})`}))));
  renderCenterArguments();
}
function renderCenterArguments(){
  const selected=centerOperation(),host=$('center-arguments');host.replaceChildren();
  if(selected)for(const [name,spec] of Object.entries(selected.operation.inputSchema.properties)){
    const label=document.createElement('label'),field=document.createElement('input');label.textContent=name;field.dataset.argument=name;field.dataset.kind=spec.type;
    field.type=spec.type==='boolean'?'checkbox':spec.type==='number'||spec.type==='integer'?'number':'text';field.maxLength=Math.min(spec.maxLength??4096,4096);
    if(spec.const!==undefined){field.value=String(spec.const);field.checked=spec.const===true;field.readOnly=true;field.disabled=true;}label.append(field);host.append(label);
  }
  const permitted=!!selected&&selected.tool.enabled&&selected.tool.identity==='VERIFIED'&&selected.operation.qualification==='QUALIFIED';
  $<HTMLButtonElement>('center-run').disabled=!permitted||centerMutation||Date.now()-centerLastOk>10000;
  fillCenterSelect('center-doc-section',(selected?.tool.documentation??[]).map(section=>({value:section,label:section})));
  $<HTMLButtonElement>('center-doc').disabled=!selected||!selected.tool.documentation.length;
}
function centerConnection(stale=false,state='DISCONNECTED'){
  if(!center){show('center-connection',`${state} - no authenticated backend observation.`);return;}
  const tunnel=typeof center.connection.tunnel==='object'?`${center.connection.tunnel.state}; poll ${center.connection.tunnel.poll}`:center.connection.tunnel;
  show('center-connection',`${stale?state+' / STALE':'CONNECTED'} - local daemon\nMCP gateway: ${center.connection.gateway} (${center.connection.gatewayEvidence??'NOT_VERIFIED'})\nTunnel: ${tunnel}\nRemote delivery: ${center.connection.delivery}; OAuth: ${center.connection.oauth}\nLocal authorization: ${center.localAuthorization}\nLast verified observation: ${center.observedAt}${stale?' (STALE)':''}`);
}
async function refreshCenter(){
  if(centerBusy)return;centerBusy=true;
  try{const reply=await centerCall({action:'snapshot'}),data=(reply as WorkerReply&{data?:CenterSnapshot}).data;
    if(!reply.ok||!data||!Array.isArray(data.projects)||!Array.isArray(data.tools)||!Array.isArray(data.runs)||!Array.isArray(data.permissions)){
      centerConnection(true,reply.code==='NOT_PAIRED'||reply.code==='SESSION_EXPIRED'||reply.code==='HTTP_FAILED'?'DISCONNECTED':'ERROR');$<HTMLButtonElement>('center-run').disabled=true;show('center-message',`Command center unavailable: ${reply.code??'INVALID_RESPONSE'}. Retained observations are STALE.`);return;
    }
    const previousProject=centerSelect('center-project').value;center=data;centerLastOk=Date.now();centerConnection();if($('center-message').textContent?.startsWith('Command center unavailable'))show('center-message','Connection restored; refreshed backend observations.');
    fillCenterSelect('center-project',data.projects.map(p=>({value:p.projectId,label:`${p.projectId} - ${p.availability}`})),data.selectedProject);
    const project=data.projects.find(p=>p.projectId===centerSelect('center-project').value);show('center-project-status',project?`${project.authorization}; project identity is approved by the daemon. No filesystem path is accepted here.`:'No approved projects.');
    const signature=JSON.stringify(data.tools);if(signature!==centerToolSignature||previousProject!==centerSelect('center-project').value){centerToolSignature=signature;renderCenterOperations();}
    const selected=centerOperation();$<HTMLButtonElement>('center-run').disabled=centerMutation||!selected||!selected.tool.enabled||selected.tool.identity!=='VERIFIED'||selected.operation.qualification!=='QUALIFIED';
    const runs=$('center-runs');runs.replaceChildren();if(!data.runs.length)runs.textContent='No durable local CLI runs.';
    for(const run of data.runs){const row=document.createElement('article'),text=document.createElement('pre');text.textContent=`${run.toolId} / ${run.operationId}\n${run.projectId} - ${run.state}\nPrincipal: ${run.principalId}; ${run.access}\nLaunch admission (not process-start proof): ${run.startedAt??'NOT_OBSERVED'}; terminal run observed: ${run.completedAt??'NOT_OBSERVED'}\n${run.events.map(e=>`${e.occurredAt} ${e.state}`).join('\n')}${run.error?`\nError status: ${run.error}`:''}`;row.append(text);
      if(run.cancellable){const button=document.createElement('button');button.type='button';button.textContent=`Cancel ${run.runId}`;button.addEventListener('click',()=>void centerAction({action:'cancel',runId:run.runId}));row.append(button);}
      const result=document.createElement('button');result.type='button';result.textContent=`View result ${run.runId}`;result.disabled=!run.resultAvailable;result.addEventListener('click',()=>void centerResult(run.runId));row.append(result);runs.append(row);
    }
    const permissions=$('center-permissions');permissions.replaceChildren();if(!data.permissions.length)permissions.textContent='No applicable local operation grants. OAuth grants no local execution permission.';
    for(const grant of data.permissions){const row=document.createElement('div'),text=document.createElement('pre');text.textContent=`${grant.projectId} / ${grant.principalId}\n${grant.toolId} / ${grant.operationId} (${grant.classification})\nGrant: ${grant.status}; expires: ${grant.expiresAt??'none'}\nTrusted consent: ${grant.trustedConsent?'recorded':'missing'}; tier: ${grant.tier}\nACTION: separate one-time approval required.`;row.append(text);
      if(grant.grantId){const button=document.createElement('button');button.type='button';button.textContent=`Revoke ${grant.operationId} for ${grant.principalId}`;button.addEventListener('click',()=>void centerAction({action:'revoke-grant',grantId:grant.grantId}));row.append(button);}permissions.append(row);
    }
  }finally{centerBusy=false;}
}
async function centerAction(request:Record<string,unknown>){
  if(centerMutation)return;centerMutation=true;$<HTMLButtonElement>('center-run').disabled=true;
  try{const reply=await centerCall(request,true);show('center-message',reply.ok?'Backend accepted the request. Activity reflects subsequent durable observations.':`Request refused: ${reply.code??'UNAVAILABLE'}. No success is claimed.`);await refreshCenter();return reply;}
  finally{centerMutation=false;const selected=centerOperation();$<HTMLButtonElement>('center-run').disabled=!selected||!selected.tool.enabled||selected.tool.identity!=='VERIFIED'||selected.operation.qualification!=='QUALIFIED'||Date.now()-centerLastOk>10000;}
}
let centerResultRun:string|undefined,centerResultCursor:string|undefined,centerResultText='',centerResultBusy=false;
async function centerResult(runId:string,next=false){
  if(centerResultBusy)return;centerResultBusy=true;$<HTMLButtonElement>('center-result-next').disabled=true;
  if(!next){centerResultText='';centerResultCursor=undefined;centerResultRun=runId;}
  try{const reply=await centerCall({action:'result',runId,...(next&&centerResultCursor?{cursor:centerResultCursor}:{})});const data=(reply as WorkerReply&{data?:{text?:string;sha256?:string;provenance?:unknown;freshness?:string;nextCursor?:string}}).data;
    if(!reply.ok||!data){show('center-result',`Result unavailable: ${reply.code??'UNAVAILABLE'}`);centerResultCursor=undefined;return;}
    if(centerResultText.length+(data.text?.length??0)>65536){show('center-result','Result exceeds the bounded preview.');centerResultCursor=undefined;return;}
    centerResultText+=data.text??'';centerResultCursor=data.nextCursor;
    show('center-result',`Run: ${runId}\n${centerResultText}\nFull result SHA-256: ${data.sha256??'NOT_VERIFIED'}\nFreshness: ${data.freshness??'NOT_VERIFIED'}\nProvenance: ${JSON.stringify(data.provenance)}${data.nextCursor?'\nMore bounded result pages available.':''}`);
  }finally{centerResultBusy=false;$('center-result-next').hidden=!centerResultCursor;$<HTMLButtonElement>('center-result-next').disabled=false;}
}
let centerHistoryBusy=false;
$('center-history-find').addEventListener('click',async()=>{
  if(centerHistoryBusy)return;centerHistoryBusy=true;$<HTMLButtonElement>('center-history-find').disabled=true;
  const runId=input('center-history-id').value.trim();
  try{const reply=await centerCall({action:'status',runId});const data=(reply as WorkerReply&{data?:{runId:string;state:string;projectId:string;toolId:string;operationId:string;events:unknown[]}}).data;
    if(!reply.ok||!data||data.runId!==runId){show('center-history-state',`Saved run unavailable: ${reply.code??'INVALID_RESPONSE'}. Exact principal and operation authorization is required.`);return;}
    show('center-history-state',JSON.stringify(data,null,2));if(data.state==='COMPLETED')await centerResult(runId);
  }finally{centerHistoryBusy=false;$<HTMLButtonElement>('center-history-find').disabled=false;}
});
$('center-result-next').addEventListener('click',()=>{if(centerResultRun&&centerResultCursor)void centerResult(centerResultRun,true);});
$('center-new-run').addEventListener('click',()=>{if(centerMutation)return;centerRequestId=undefined;centerRequestPayload='';show('center-message','A new invocation is prepared. Review the exact operation and arguments, then Run.');});
$('center-refresh').addEventListener('click',()=>{void refreshCenter();void connectedTools();});
$('center-project').addEventListener('change',()=>{renderCenterOperations();void centerAction({action:'select',projectId:centerSelect('center-project').value});});
$('center-operation').addEventListener('change',renderCenterArguments);
$('center-run').addEventListener('click',()=>{
  const selected=centerOperation();if(!selected||centerMutation)return;
  const args:Record<string,string|number|boolean>={};for(const field of Array.from($('center-arguments').querySelectorAll<HTMLInputElement>('input'))){const name=field.dataset.argument!;args[name]=field.dataset.kind==='boolean'?field.checked:field.type==='number'?Number(field.value):field.value;}
  const payload={action:'run',projectId:selected.tool.projectId,toolId:selected.tool.toolId,operationId:selected.operation.operationId,arguments:args};const fingerprint=JSON.stringify(payload);
  // Retain identity across uncertain responses. An explicit later click with the same input is a replay, not another effect.
  if(!centerRequestId||centerRequestPayload!==fingerprint){centerRequestId='req.'+crypto.randomUUID();centerRequestPayload=fingerprint;}
  void centerAction({...payload,requestId:centerRequestId});
});
$('center-doc').addEventListener('click',async()=>{const selected=centerOperation();if(!selected)return;const reply=await centerCall({action:'documentation',toolId:selected.tool.toolId,section:centerSelect('center-doc-section').value});const d=(reply as WorkerReply&{data?:{text:string;sha256:string;sourceVersion:string}}).data;show('center-doc-text',reply.ok&&d?`${d.text}\nVersion ${d.sourceVersion}; SHA-256 ${d.sha256}`:`Documentation unavailable: ${reply.code??'UNAVAILABLE'}`);});
void refreshCenter();void connectedTools();
