/**
 * Side panel (C11): untrusted presentation and user input only. It never performs HTTP, never receives
 * the daemon credential and never stores anything. Every action is an explicit button press that sends one
 * typed message to the secure worker; secret inputs are cleared as soon as a request is sent.
 */

// Pure diagnostics vocabulary only (a dedicated subpath: no schema library is bundled into the panel).
import { OPERATION_LABELS, describeFailure, formatDiagEvent, formatFailure, makeDiagEvent, newCorrelationId, type DiagEventV1, type FailureDetailV1 } from '@my-centcom/contracts/diagnostics';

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
    default: return 'UNEXPECTED_REPLY';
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

interface WfOp { projectId: string; pluginId: string; operationId: string; effectClass: string; consent: string }
interface WfView {
  version: number; phase: string; connection: string;
  operations: WfOp[]; preferred: { projectId: string; pluginId: string; operationId: string } | null;
  capture: { captureId: string; text: string; sha256: string; bytes: number; source: string; state: string; expiresAt: string } | null;
  run: { runId: string; lifecycleState: string; consent: string } | null;
  ret: { returnId: string; text: string; sha256: string; bytes: number; state: string; code: string | null; rebinds: number } | null;
  problem: FailureDetailV1 | null;
}

let wf: WfView | undefined;
let wfVersion = -1;
let advancedTouched = false;
$('advanced').addEventListener('toggle', () => { advancedTouched = true; });

const opKey = (o: { projectId: string; pluginId: string; operationId: string }): string => `${o.projectId} ${o.pluginId} ${o.operationId}`;
const shortHost = (u: string): string => { try { const x = new URL(u); return `${x.origin}${x.pathname.length > 1 ? ' (conversation)' : ''}`; } catch { return 'the source tab'; } };

const PHASE_TEXT: Record<string, string> = {
  CONNECTING: 'Connecting to the local daemon...',
  REPAIR: 'Not connected to the local daemon.',
  NO_CAPTURE: 'Select an instruction on the page, then click the my-centcom toolbar icon.',
  CAPTURED: 'Captured. Review the text, then click Run.',
  AWAITING_RISK_APPROVAL: 'Waiting for your local confirmation.',
  QUEUED: 'Queued...',
  RUNNING: 'Running...',
  COMPLETED: 'Completed. Preparing the result...',
  RETURN_READY: 'Result ready. Review it, then click Insert Draft.',
  INSERTED_UNSENT: 'Inserted as an UNSENT draft. Review it in the conversation and send it yourself.',
  RETURN_STALE: 'The original conversation tab changed, so nothing was inserted.',
  INSERT_FAILED: 'Insert failed; nothing was sent.',
  FAILED: 'The run failed. Nothing was returned.',
  UNKNOWN: 'The run outcome is UNKNOWN (for example the daemon stopped during it). It is never restarted automatically.',
  CANCELLED: 'The run was cancelled.',
};

function renderWorkflow(v: WfView): void {
  wf = v;
  const lines: string[] = [];
  let text = '';
  if (v.phase === 'CAPTURED' && v.capture) { text = v.capture.text; lines.push(`${v.capture.bytes} bytes from ${shortHost(v.capture.source)}. Rendered selection text (not the original Markdown source).`); }
  else if (v.ret && ['RETURN_READY', 'INSERT_FAILED', 'RETURN_STALE', 'INSERTED_UNSENT'].includes(v.phase)) { text = v.ret.text; lines.push(`${v.ret.bytes} bytes, sha256 ${v.ret.sha256.slice(0, 12)}..., reported by the operation (not verified output).`); }
  else if (v.capture && v.capture.state === 'CAPTURED_NOT_STORED') { text = v.capture.text; lines.push('Captured locally; it will be stored once the connection is repaired.'); }
  if (v.phase === 'AWAITING_RISK_APPROVAL') lines.push('This operation needs a separate confirmation on this computer. In a terminal run: npm run centcom -- confirm');
  if (v.phase === 'RETURN_STALE') lines.push('Open the conversation where you want the draft, click the toolbar icon there, then "Use this tab for the result". The operation is not run again.');
  if (v.run && v.phase !== 'CAPTURED') lines.push(`Run ${v.run.lifecycleState}${v.run.consent === 'RUN_CLICK' ? ' (started by your Run click)' : ''}.`);
  if (v.problem) lines.push('', formatFailure(v.problem));
  show('wf-status', PHASE_TEXT[v.phase] ?? v.phase);
  show('wf-detail', lines.join('\n'));
  show('wf-text', text);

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
  }
  $('wf-op-label').hidden = !(v.phase === 'CAPTURED' && v.operations.length > 0);

  const primary = $<HTMLButtonElement>('wf-primary');
  const label: Record<string, string> = { CAPTURED: 'Run', RETURN_READY: 'Insert Draft', INSERT_FAILED: 'Insert Draft', REPAIR: 'Repair connection' };
  primary.textContent = label[v.phase] ?? (v.phase === 'RUNNING' || v.phase === 'QUEUED' ? 'Running...' : v.phase === 'INSERTED_UNSENT' ? 'Done' : 'Run');
  primary.disabled = !(v.phase in label) || (v.phase === 'CAPTURED' && v.operations.length === 0);
  $('wf-rebind').hidden = v.phase !== 'RETURN_STALE';
  $('wf-dismiss').hidden = !(v.capture && v.capture.captureId && !['RUNNING', 'QUEUED'].includes(v.phase));
  $('wf-repair').hidden = v.phase === 'REPAIR'; // in REPAIR it is the primary action
  // Without the one-time setup the manual recovery controls are the only way in: show them (unless the user closed the section).
  if (v.phase === 'REPAIR' && !advancedTouched) ($('advanced') as HTMLDetailsElement).open = true;
}

const sleepMs = (ms: number) => new Promise((r) => setTimeout(r, ms));
let wfInFlight = false;

async function workflowLoop(): Promise<void> {
  for (;;) {
    const r = await send({ type: 'GET_WORKFLOW', sinceVersion: wfVersion, waitMs: wfVersion < 0 ? 0 : 20000 });
    const v = (r as unknown as { view?: WfView }).view;
    if (r.ok && v) { wfVersion = v.version; if (!wfInFlight) renderWorkflow(v); }
    else { show('wf-status', 'The extension service worker is not answering.'); show('wf-detail', failureText(r)); wfVersion = -1; await sleepMs(3000); }
  }
}

async function wfAct(message: Record<string, unknown>): Promise<void> {
  if (wfInFlight) return;
  wfInFlight = true;
  for (const b of ['wf-primary', 'wf-rebind', 'wf-capture', 'wf-dismiss', 'wf-repair']) $<HTMLButtonElement>(b).disabled = true;
  try {
    const reply = await send(message);
    show('result', describe(reply));
    if (!reply.ok) show('wf-detail', failureText(reply));
    const r = await send({ type: 'GET_WORKFLOW', sinceVersion: -1, waitMs: 0 });
    const v = (r as unknown as { view?: WfView }).view;
    if (r.ok && v) { wfVersion = v.version; wfInFlight = false; renderWorkflow(v); if (!reply.ok) show('wf-detail', `${$('wf-detail').textContent ?? ''}\n\n${failureText(reply)}`); }
  } finally {
    wfInFlight = false;
    for (const b of ['wf-rebind', 'wf-capture', 'wf-dismiss', 'wf-repair']) $<HTMLButtonElement>(b).disabled = false;
    if (wf) renderWorkflow(wf);
  }
}

$('wf-primary').addEventListener('click', () => {
  const v = wf;
  if (!v) return;
  const activation = navigator.userActivation.isActive;
  if (v.phase === 'CAPTURED' && v.capture) {
    const o = v.operations.find((x) => opKey(x) === $<HTMLSelectElement>('wf-op').value);
    if (!o) { show('wf-detail', formatFailure(describeFailure({ operation: OPERATION_LABELS.RUN, code: 'OPERATION_NOT_SELECTED', component: 'PANEL' }))); return; }
    void wfAct({ type: 'RUN', captureId: v.capture.captureId, projectId: o.projectId, pluginId: o.pluginId, operationId: o.operationId, userActivation: activation });
  } else if ((v.phase === 'RETURN_READY' || v.phase === 'INSERT_FAILED') && v.ret) {
    void wfAct({ type: 'INSERT_RETURN', returnId: v.ret.returnId, userActivation: activation });
  } else if (v.phase === 'REPAIR') {
    void wfAct({ type: 'REPAIR' });
  }
});

$('wf-op').addEventListener('change', () => {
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

void workflowLoop();

/** Redacted troubleshooting export: the worker's ring + this panel's events. Shown in a read-only <pre>; the user copies it by hand. */
$('diag-btn').addEventListener('click', () => {
  void (async () => {
    const r = await send({ type: 'GET_DIAGNOSTICS' });
    const panelPart = panelEvents.map(formatDiagEvent).join('\n');
    show('diag-out', r.ok && typeof r.text === 'string' ? `${r.text}\n${panelPart}` : `${failureText(r)}\n${panelPart}`);
  })();
});
