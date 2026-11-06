import {
  PairCompleteResponseV1Schema,
  PrepareIntentResponseV1Schema,
  RunStatusResponseV1Schema,
  RunDecisionResponseV1Schema,
  RunCancelAcceptedResponseV1Schema,
  PROMPT_MAX_UTF8_BYTES_STDIN_V1,
  SCHEMA_VERSION_V1,
} from '@my-centcom/contracts';

/**
 * Secure control worker (C01, B02-D). The ONLY holder of the daemon bearer and the ONLY component that
 * performs loopback HTTP. The side panel is untrusted presentation: it sends six typed messages and
 * receives only sanitized results. There is no generic HTTP proxy action, no storage and no web-page
 * injection. The worker never chooses an executable, arguments, environment, sandbox or effect class: PREPARE names only a
 * project, plugin and operation ID plus the prompt text, and the daemon decides everything else. The worker launches nothing. The bearer lives in worker memory; if Chrome suspends the worker the
 * user must pair again with a fresh one-time code.
 */

const FETCH_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 65_536;

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SECRET_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const BEARER_PATTERN = /^[A-Za-z0-9_-]{1,512}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export type ErrorCode =
  | 'SENDER_DENIED' | 'INVALID_REQUEST' | 'NOT_PAIRED' | 'BUSY'
  | 'DAEMON_UNREACHABLE' | 'DAEMON_TIMEOUT' | 'UNEXPECTED_RESPONSE' | 'INTERNAL_ERROR'
  | 'VALIDATION_FAILED' | 'UNAUTHENTICATED' | 'ORIGIN_DENIED' | 'PAIRING_DENIED' | 'GRANT_DENIED'
  | 'APPROVAL_DENIED' | 'DENIED' | 'NOT_FOUND' | 'STATE_CONFLICT' | 'PAYLOAD_TOO_LARGE' | 'SERVER_ERROR';

/** Daemon error codes the panel may be told about; anything else is collapsed to a status-derived code. */
const FORWARDED_CODES: ReadonlySet<string> = new Set([
  'VALIDATION_FAILED', 'UNAUTHENTICATED', 'ORIGIN_DENIED', 'PAIRING_DENIED', 'GRANT_DENIED',
  'APPROVAL_DENIED', 'NOT_FOUND', 'STATE_CONFLICT', 'PAYLOAD_TOO_LARGE',
]);

export type PanelMessage =
  | { type: 'PAIR'; port: number; challengeId: string; code: string }
  | { type: 'PREPARE'; projectId: string; pluginId: string; operationId: string; prompt: string }
  | { type: 'GET_STATUS'; runId: string }
  | { type: 'APPROVE'; runId: string; approvalId: string; approvalCode: string }
  | { type: 'CANCEL'; runId: string; reason: string }
  | { type: 'DISCONNECT' };

export type Reply =
  | { ok: true; type: 'PAIRED'; port: number; expiresAt: string }
  | { ok: true; type: 'PREPARED'; runId: string; lifecycleState: string; duplicate: boolean }
  | { ok: true; type: 'CANCEL_ACCEPTED'; runId: string; lifecycleState: string; updatedAt: string }
  | { ok: true; type: 'STATUS'; runId: string; lifecycleState: string; updatedAt: string }
  | { ok: true; type: 'DECISION'; runId: string; lifecycleState: string; updatedAt: string; duplicate: boolean }
  | { ok: true; type: 'DISCONNECTED' }
  | { ok: false; code: ErrorCode };

const EXPECTED_KEYS: Readonly<Record<PanelMessage['type'], readonly string[]>> = {
  PAIR: ['challengeId', 'code', 'port', 'type'],
  PREPARE: ['operationId', 'pluginId', 'projectId', 'prompt', 'type'],
  GET_STATUS: ['runId', 'type'],
  APPROVE: ['approvalCode', 'approvalId', 'runId', 'type'],
  CANCEL: ['reason', 'runId', 'type'],
  DISCONNECT: ['type'],
};

const fail = (code: ErrorCode): Reply => ({ ok: false, code });

// ---------------------------------------------------------------------------
// Session state: worker memory only. Never persisted, never sent to the panel.
// ---------------------------------------------------------------------------

interface Session {
  readonly endpoint: string; // pinned canonical http://127.0.0.1:<port>
  readonly port: number;
  readonly bearer: string;
  readonly expiresAtMs: number;
}

let session: Session | undefined;
let busy = false;

// ---------------------------------------------------------------------------
// Validation (before any network access)
// ---------------------------------------------------------------------------

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v) && Object.prototype.toString.call(v) === '[object Object]';

function parseMessage(raw: unknown): PanelMessage | undefined {
  if (!isPlainObject(raw)) return undefined;
  const type = raw.type;
  if (typeof type !== 'string' || !Object.prototype.hasOwnProperty.call(EXPECTED_KEYS, type)) return undefined;
  const keys = Object.keys(raw).sort();
  const expected = EXPECTED_KEYS[type as PanelMessage['type']];
  if (keys.length !== expected.length || keys.some((k, i) => k !== expected[i])) return undefined;

  const idOk = (v: unknown): v is string => typeof v === 'string' && ID_PATTERN.test(v);
  const secretOk = (v: unknown): v is string => typeof v === 'string' && SECRET_PATTERN.test(v);

  switch (type) {
    case 'PAIR': {
      const { port, challengeId, code } = raw;
      if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) return undefined;
      if (!idOk(challengeId) || !secretOk(code)) return undefined;
      return { type, port, challengeId, code };
    }
    case 'PREPARE': {
      const { projectId, pluginId, operationId, prompt } = raw;
      if (!idOk(projectId) || !idOk(pluginId) || !idOk(operationId)) return undefined;
      // The prompt is exact user text (line breaks, code fences, any Unicode). Only size, emptiness and well-formedness are checked here;
      // the daemon applies the per-operation byte ceiling (16384 by default, up to 32768 for stdin operations) and the 64 KiB body limit.
      if (typeof prompt !== 'string' || prompt.trim().length === 0) return undefined;
      if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(prompt)) return undefined;
      if (new TextEncoder().encode(prompt).length > PROMPT_MAX_UTF8_BYTES_STDIN_V1) return undefined;
      return { type, projectId, pluginId, operationId, prompt };
    }
    case 'GET_STATUS': {
      if (!idOk(raw.runId)) return undefined;
      return { type, runId: raw.runId };
    }
    case 'APPROVE': {
      if (!idOk(raw.runId) || !idOk(raw.approvalId) || !secretOk(raw.approvalCode)) return undefined;
      return { type, runId: raw.runId, approvalId: raw.approvalId, approvalCode: raw.approvalCode };
    }
    case 'CANCEL': {
      const { runId, reason } = raw;
      if (!idOk(runId) || typeof reason !== 'string') return undefined;
      const trimmed = reason.trim();
      if (trimmed.length < 1 || trimmed.length > 128 || CONTROL_CHARS.test(trimmed)) return undefined;
      return { type, runId, reason: trimmed };
    }
    case 'DISCONNECT':
      return { type };
    default:
      return undefined;
  }
}

/** The extension's own origin, built explicitly (URL.origin of a non-special scheme is not portable). */
const ownOrigin = (): string => `chrome-extension://${chrome.runtime.id}`;

/** Only this extension's own side panel page, in its top frame, may drive the worker. */
function senderAllowed(sender: chrome.runtime.MessageSender | undefined): boolean {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  const panelUrl = chrome.runtime.getURL('sidepanel/index.html');
  if (sender.url !== panelUrl) return false; // rejects web pages, content scripts, query variants, other extension pages
  if (sender.origin !== ownOrigin()) return false;
  return sender.frameId === undefined || sender.frameId === 0; // rejects iframes
}

// ---------------------------------------------------------------------------
// HTTP to the pinned loopback daemon
// ---------------------------------------------------------------------------

type HttpResult =
  | { kind: 'response'; status: number; json: unknown }
  | { kind: 'failure'; code: ErrorCode };

async function readCapped(res: Response): Promise<string | undefined> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { all.set(c, off); off += c.byteLength; }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(all);
  } catch {
    return undefined;
  }
}

async function http(endpoint: string, method: 'GET' | 'POST', path: string, bearer: string | undefined, body?: unknown): Promise<HttpResult> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (bearer !== undefined) headers.authorization = `Bearer ${bearer}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(`${endpoint}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error', // a 3xx must never replay the bearer elsewhere
      credentials: 'omit',
      cache: 'no-store',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
  } catch (e) {
    const name = (e as { name?: string } | null)?.name;
    return { kind: 'failure', code: name === 'TimeoutError' || name === 'AbortError' ? 'DAEMON_TIMEOUT' : 'DAEMON_UNREACHABLE' };
  }
  if (res.redirected || !res.url.startsWith(`${endpoint}/`)) return { kind: 'failure', code: 'UNEXPECTED_RESPONSE' };
  let text: string | undefined;
  try {
    text = await readCapped(res);
  } catch (e) {
    const name = (e as { name?: string } | null)?.name;
    return { kind: 'failure', code: name === 'TimeoutError' || name === 'AbortError' ? 'DAEMON_TIMEOUT' : 'DAEMON_UNREACHABLE' };
  }
  if (text === undefined || !(res.headers.get('content-type') ?? '').toLowerCase().startsWith('application/json')) {
    return { kind: 'failure', code: 'UNEXPECTED_RESPONSE' };
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return { kind: 'failure', code: 'UNEXPECTED_RESPONSE' };
  }
  return { kind: 'response', status: res.status, json };
}

function statusToCode(status: number): ErrorCode {
  if (status === 400) return 'VALIDATION_FAILED';
  if (status === 401) return 'UNAUTHENTICATED';
  if (status === 403) return 'DENIED';
  if (status === 404) return 'NOT_FOUND';
  if (status === 409) return 'STATE_CONFLICT';
  if (status === 413) return 'PAYLOAD_TOO_LARGE';
  if (status >= 500) return 'SERVER_ERROR';
  return 'UNEXPECTED_RESPONSE';
}

/** Never forwards daemon text: only an allowlisted code, or a code derived from the HTTP status. */
function errorFrom(r: { status: number; json: unknown }): Reply {
  const err = isPlainObject(r.json) && isPlainObject(r.json.error) ? r.json.error.code : undefined;
  if (typeof err === 'string' && FORWARDED_CODES.has(err)) return fail(err as ErrorCode);
  return fail(statusToCode(r.status));
}

function authedSession(): Session | undefined {
  if (!session) return undefined;
  if (session.expiresAtMs <= Date.now()) {
    session = undefined;
    return undefined;
  }
  return session;
}

/**
 * A rejected bearer ends the session at once (fail closed). An origin refusal fails that one request but
 * keeps the session: it does not show the bearer is bad, and the bearer only ever goes to the pinned endpoint.
 */
function dropSessionIfRejected(s: Session, reply: Reply): void {
  if (!reply.ok && reply.code === 'UNAUTHENTICATED' && session === s) session = undefined;
}

const runPath = (runId: string): string => `/v1/runs/${encodeURIComponent(runId)}`;

async function pair(m: Extract<PanelMessage, { type: 'PAIR' }>): Promise<Reply> {
  session = undefined; // pairing always starts from nothing: no bearer can follow the user to a new endpoint
  const endpoint = `http://127.0.0.1:${m.port}`;
  const r = await http(endpoint, 'POST', '/v1/pairing/complete', undefined, {
    schemaVersion: SCHEMA_VERSION_V1,
    challengeId: m.challengeId,
    code: m.code,
  });
  if (r.kind === 'failure') return fail(r.code);
  if (r.status !== 200) return errorFrom(r);
  const parsed = PairCompleteResponseV1Schema.safeParse(r.json);
  if (!parsed.success) return fail('UNEXPECTED_RESPONSE');
  const expiresAtMs = Date.parse(parsed.data.expiresAt);
  if (parsed.data.pairedOrigin !== ownOrigin() || !BEARER_PATTERN.test(parsed.data.bearerToken) || !(expiresAtMs > Date.now())) {
    return fail('UNEXPECTED_RESPONSE');
  }
  session = { endpoint, port: m.port, bearer: parsed.data.bearerToken, expiresAtMs };
  return { ok: true, type: 'PAIRED', port: m.port, expiresAt: parsed.data.expiresAt };
}

async function prepare(m: Extract<PanelMessage, { type: 'PREPARE' }>): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const requestId = `req.${crypto.randomUUID()}`;
  const r = await http(s.endpoint, 'POST', '/v1/runs/prepare', s.bearer, {
    schemaVersion: SCHEMA_VERSION_V1,
    requestId,
    projectId: m.projectId,
    pluginId: m.pluginId,
    operationId: m.operationId,
    idempotencyKey: `idem.${crypto.randomUUID()}`,
    params: { prompt: m.prompt },
    requestedAt: new Date().toISOString(),
    requiresUserApproval: true,
  });
  if (r.kind === 'failure') return fail(r.code);
  if (r.status !== 200 && r.status !== 202) { const e = errorFrom(r); dropSessionIfRejected(s, e); return e; }
  const parsed = PrepareIntentResponseV1Schema.safeParse(r.json);
  if (!parsed.success || parsed.data.requestId !== requestId) return fail('UNEXPECTED_RESPONSE');
  return { ok: true, type: 'PREPARED', runId: parsed.data.runId, lifecycleState: parsed.data.lifecycleState, duplicate: parsed.data.duplicate };
}

async function getStatus(m: Extract<PanelMessage, { type: 'GET_STATUS' }>): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  // POST, not GET: Chromium attaches the exact extension Origin to a JSON POST but never to an extension GET.
  const r = await http(s.endpoint, 'POST', `${runPath(m.runId)}/status`, s.bearer, { schemaVersion: SCHEMA_VERSION_V1 });
  if (r.kind === 'failure') return fail(r.code);
  if (r.status !== 200) { const e = errorFrom(r); dropSessionIfRejected(s, e); return e; }
  const parsed = RunStatusResponseV1Schema.safeParse(r.json);
  if (!parsed.success || parsed.data.runId !== m.runId) return fail('UNEXPECTED_RESPONSE');
  return { ok: true, type: 'STATUS', runId: parsed.data.runId, lifecycleState: parsed.data.lifecycleState, updatedAt: parsed.data.updatedAt };
}

async function decide(runId: string, action: 'approve' | 'cancel', body: Record<string, unknown>): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const r = await http(s.endpoint, 'POST', `${runPath(runId)}/${action}`, s.bearer, { schemaVersion: SCHEMA_VERSION_V1, ...body });
  if (r.kind === 'failure') return fail(r.code);
  if (action === 'cancel' && r.status === 202) {
    // A run that is already starting/running: the daemon persisted CANCEL_REQUESTED; the terminal state arrives via status.
    const accepted = RunCancelAcceptedResponseV1Schema.safeParse(r.json);
    if (!accepted.success || accepted.data.runId !== runId) return fail('UNEXPECTED_RESPONSE');
    return { ok: true, type: 'CANCEL_ACCEPTED', runId: accepted.data.runId, lifecycleState: accepted.data.lifecycleState, updatedAt: accepted.data.updatedAt };
  }
  if (r.status !== 200) { const e = errorFrom(r); dropSessionIfRejected(s, e); return e; }
  const parsed = RunDecisionResponseV1Schema.safeParse(r.json);
  const expectedState = action === 'approve' ? 'QUEUED' : 'CANCELLED';
  // An approve must answer QUEUED; a cancel must answer CANCELLED. Anything else is not trusted.
  if (!parsed.success || parsed.data.runId !== runId || parsed.data.lifecycleState !== expectedState) return fail('UNEXPECTED_RESPONSE');
  return { ok: true, type: 'DECISION', runId: parsed.data.runId, lifecycleState: parsed.data.lifecycleState, updatedAt: parsed.data.updatedAt, duplicate: parsed.data.duplicate };
}

export async function handleMessage(raw: unknown, sender: chrome.runtime.MessageSender | undefined): Promise<Reply> {
  if (!senderAllowed(sender)) return fail('SENDER_DENIED');
  const m = parseMessage(raw);
  if (!m) return fail('INVALID_REQUEST');
  if (m.type === 'DISCONNECT') {
    session = undefined;
    return { ok: true, type: 'DISCONNECTED' };
  }
  if (m.type === 'GET_STATUS') return getStatus(m); // read-only; may overlap with other calls
  // Pairing and decisions are serialised: one in flight at a time, never auto-retried.
  if (busy) return fail('BUSY');
  busy = true;
  try {
    if (m.type === 'PAIR') return await pair(m);
    if (m.type === 'PREPARE') return await prepare(m);
    if (m.type === 'APPROVE') return await decide(m.runId, 'approve', { approvalId: m.approvalId, approvalCode: m.approvalCode });
    return await decide(m.runId, 'cancel', { reason: m.reason });
  } finally {
    busy = false;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse, () => sendResponse(fail('INTERNAL_ERROR')));
  return true; // asynchronous response
});

// Supported mechanism for opening the panel from the toolbar action. Whether a physical click works in
// headless Chromium is NOT verified here; failure to configure it must not break the worker.
try {
  void chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => undefined);
} catch {
  /* sidePanel unavailable */
}
