/**
 * Side panel (C11): untrusted presentation and user input only. It never performs HTTP, never receives
 * the daemon credential and never stores anything. Every action is an explicit button press that sends one
 * typed message to the secure worker; secret inputs are cleared as soon as a request is sent.
 */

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

async function send(message: Record<string, unknown>): Promise<WorkerReply> {
  try {
    const reply = (await chrome.runtime.sendMessage(message)) as WorkerReply | undefined;
    return reply && typeof reply === 'object' ? reply : { ok: false, code: 'WORKER_UNAVAILABLE' };
  } catch {
    return { ok: false, code: 'WORKER_UNAVAILABLE' };
  }
}

/** Text is written with textContent only: nothing from the worker or daemon is ever interpreted as HTML. */
function show(id: string, text: string): void {
  $(id).textContent = text;
}

const describe = (r: WorkerReply): string => {
  if (!r.ok) return `FAILED ${String(r.code ?? 'UNKNOWN').slice(0, 40)}`;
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
    show('conn-status', 'FAILED INVALID_PORT');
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
    show('cap-meta', r.ok ? 'Nothing captured.' : `FAILED ${String(r.code ?? 'UNKNOWN').slice(0, 40)}`);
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
    show('ret-meta', r.ok ? 'Nothing prepared.' : `FAILED ${String(r.code ?? 'UNKNOWN').slice(0, 40)}`);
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
