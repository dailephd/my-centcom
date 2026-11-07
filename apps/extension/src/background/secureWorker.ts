import {
  PairCompleteResponseV1Schema,
  PrepareIntentResponseV1Schema,
  RunStatusResponseV1Schema,
  RunDecisionResponseV1Schema,
  RunCancelAcceptedResponseV1Schema,
  PROMPT_MAX_UTF8_BYTES_STDIN_V1,
  ReturnSnapshotResponseV1Schema,
  ReturnCargoV1Schema,
  ComposerInsertionV1Schema,
  SCHEMA_VERSION_V1,
  CORRELATION_HEADER,
  OPERATION_LABELS,
  describeFailure,
  formatDiagEvent,
  makeDiagEvent,
  newCorrelationId,
  sanitizeFieldIssues,
  validCorrelationId,
  type DiagComponent,
  type DiagEventV1,
  type DiagLevel,
  type DiagOutcome,
  type FailureDetailV1,
  type FieldIssue,
  type FieldReason,
} from '@my-centcom/contracts';
import { insertInPage } from '../content/secureInsert.js';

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

// Capture allowlist (SW-055). Production: exactly the ChatGPT web origin. A test build may add ONE explicit origin through the build-time
// define below (apps/extension/scripts/build.mjs --capture-test-origin, secure test builds only); there is no runtime or message-driven way
// to add an origin, and no wildcard.
declare const __CAPTURE_ORIGINS__: readonly string[] | undefined;
const captureOrigins = (): readonly string[] => (typeof __CAPTURE_ORIGINS__ !== 'undefined' && Array.isArray(__CAPTURE_ORIGINS__) ? __CAPTURE_ORIGINS__ : ['https://chatgpt.com']);
const CAPTURE_TTL_MS = 120_000;
const CAPTURE_MAX_BYTES = 32_768;

export type ErrorCode =
  | 'NO_USER_ACTION' | 'TAB_UNAVAILABLE' | 'TAB_NOT_ACTIVE' | 'TAB_ACCESS_NOT_GRANTED' | 'ORIGIN_NOT_ALLOWED' | 'CAPTURE_NOT_PERMITTED' | 'EMPTY_SELECTION'
  | 'SELECTION_TOO_LARGE' | 'EDITABLE_SELECTION' | 'AMBIGUOUS_SELECTION' | 'HIDDEN_SELECTION' | 'NOT_TOP_FRAME' | 'NO_CAPTURE'
  | 'CAPTURE_EXPIRED' | 'TAB_CHANGED' | 'DOCUMENT_CHANGED' | 'SELECTION_CHANGED' | 'ALREADY_DISPATCHED'
  | 'NO_ORIGIN_BINDING' | 'NO_RETURN' | 'RETURN_EXPIRED' | 'ALREADY_INSERTED' | 'RETURN_NOT_AVAILABLE' | 'RETURN_CONFLICT' | 'RETURN_CHANGED' | 'INSERT_NOT_PERMITTED'
  | 'COMPOSER_UNAVAILABLE' | 'COMPOSER_AMBIGUOUS' | 'COMPOSER_UNSUPPORTED' | 'COMPOSER_NOT_EMPTY' | 'READBACK_MISMATCH' | 'INSERT_FAILED'
  | 'SENDER_DENIED' | 'INVALID_REQUEST' | 'INVALID_FIELD' | 'NOT_PAIRED' | 'BUSY'
  | 'DAEMON_UNREACHABLE' | 'DAEMON_TIMEOUT' | 'UNEXPECTED_RESPONSE' | 'INTERNAL_ERROR'
  | 'VALIDATION_FAILED' | 'UNAUTHENTICATED' | 'ORIGIN_DENIED' | 'PAIRING_DENIED' | 'GRANT_DENIED'
  | 'APPROVAL_DENIED' | 'DENIED' | 'NOT_FOUND' | 'STATE_CONFLICT' | 'PAYLOAD_TOO_LARGE' | 'SERVER_ERROR';

/** Daemon error codes the panel may be told about; anything else is collapsed to a status-derived code. */
const FORWARDED_CODES: ReadonlySet<string> = new Set([
  'VALIDATION_FAILED', 'UNAUTHENTICATED', 'ORIGIN_DENIED', 'PAIRING_DENIED', 'GRANT_DENIED',
  'APPROVAL_DENIED', 'NOT_FOUND', 'STATE_CONFLICT', 'PAYLOAD_TOO_LARGE', 'RETURN_NOT_AVAILABLE', 'RETURN_CONFLICT',
]);

export type PanelMessage =
  | { type: 'PAIR'; port: number; challengeId: string; code: string }
  | { type: 'PREPARE'; projectId: string; pluginId: string; operationId: string; prompt: string }
  | { type: 'CAPTURE'; tabId: number; userActivation: boolean }
  | { type: 'GET_CAPTURE' }
  | { type: 'DISPATCH'; captureId: string; projectId: string; pluginId: string; operationId: string }
  | { type: 'PREPARE_RETURN'; runId: string }
  | { type: 'GET_RETURN' }
  | { type: 'INSERT_RETURN'; returnId: string; userActivation: boolean }
  | { type: 'GET_STATUS'; runId: string }
  | { type: 'APPROVE'; runId: string; approvalId: string; approvalCode: string }
  | { type: 'CANCEL'; runId: string; reason: string }
  | { type: 'DISCONNECT' }
  | { type: 'GET_DIAGNOSTICS' };

export type Reply =
  | { ok: true; type: 'PAIRED'; port: number; expiresAt: string }
  | { ok: true; type: 'CAPTURED'; view: CaptureView }
  | { ok: true; type: 'NO_CAPTURE_HELD' }
  | { ok: true; type: 'RETURN_PREPARED'; view: ReturnView }
  | { ok: true; type: 'NO_RETURN_HELD' }
  | { ok: true; type: 'INSERTED'; receipt: InsertReceipt }
  | { ok: true; type: 'PREPARED'; runId: string; lifecycleState: string; duplicate: boolean; captureSha256?: string }
  | { ok: true; type: 'CANCEL_ACCEPTED'; runId: string; lifecycleState: string; updatedAt: string }
  | { ok: true; type: 'STATUS'; runId: string; lifecycleState: string; updatedAt: string }
  | { ok: true; type: 'DECISION'; runId: string; lifecycleState: string; updatedAt: string; duplicate: boolean }
  | { ok: true; type: 'DISCONNECTED' }
  | { ok: true; type: 'DIAGNOSTICS'; text: string; count: number }
  | { ok: false; code: ErrorCode; diag?: FailureDetailV1; _x?: FailExtra };

const EXPECTED_KEYS: Readonly<Record<PanelMessage['type'], readonly string[]>> = {
  PAIR: ['challengeId', 'code', 'port', 'type'],
  PREPARE: ['operationId', 'pluginId', 'projectId', 'prompt', 'type'],
  CAPTURE: ['tabId', 'type', 'userActivation'],
  GET_CAPTURE: ['type'],
  DISPATCH: ['captureId', 'operationId', 'pluginId', 'projectId', 'type'],
  PREPARE_RETURN: ['runId', 'type'],
  GET_RETURN: ['type'],
  INSERT_RETURN: ['returnId', 'type', 'userActivation'],
  GET_STATUS: ['runId', 'type'],
  APPROVE: ['approvalCode', 'approvalId', 'runId', 'type'],
  CANCEL: ['reason', 'runId', 'type'],
  DISCONNECT: ['type'],
  GET_DIAGNOSTICS: ['type'],
};

/** Internal carrier for what a failure site knows; handleMessage turns it into the public `diag` and removes it. */
interface FailExtra { fields?: FieldIssue[]; httpStatus?: number; component?: DiagComponent; note?: string }
const fail = (code: ErrorCode, extra?: FailExtra): Reply => (extra ? { ok: false, code, _x: extra } : { ok: false, code });

// ---------------------------------------------------------------------------
// Diagnostics (SW-062): a bounded in-memory ring of sanitised events. Nothing is persisted (the manifest has no storage permission) and
// nothing sensitive can enter: every event is built by the shared makeDiagEvent (secrets, codes, prompts, page text and paths are removed).
// A suspended worker loses the ring; the daemon's rotated log is the durable record, joined by the correlation id.
// ---------------------------------------------------------------------------

const DIAG_RING_MAX = 200;
const diagRing: DiagEventV1[] = [];
const workerStartedAt = new Date().toISOString();
let everPaired = false;
let sessionEnd: 'EXPIRED' | 'REJECTED_BY_DAEMON' | 'DISCONNECTED' | undefined;

function wlog(level: DiagLevel, component: DiagComponent, operation: string, event: string, f: { correlationId?: string; outcome?: DiagOutcome; elapsedMs?: number; meta?: unknown } = {}): void {
  try {
    diagRing.push(makeDiagEvent({ level, component, operation, event, ...f }));
    if (diagRing.length > DIAG_RING_MAX) diagRing.splice(0, diagRing.length - DIAG_RING_MAX);
  } catch { /* diagnostics can never change an outcome */ }
}
wlog('INFO', 'WORKER', 'worker.start', 'WORKER_STARTED', { outcome: 'OK' });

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

type ParseOutcome = { m: PanelMessage } | { code: 'INVALID_REQUEST' | 'INVALID_FIELD'; fields: FieldIssue[] };

const strIssue = (v: unknown, re: RegExp): FieldReason | undefined =>
  v === undefined ? 'MISSING' : typeof v !== 'string' ? 'WRONG_TYPE' : v.length === 0 ? 'EMPTY' : v.length > 128 ? 'TOO_LONG' : re.test(v) ? undefined : 'BAD_FORMAT';

/**
 * Validates the panel message and, when it is unacceptable, says WHICH FIELD and WHY (a fixed reason vocabulary). The offending value itself is
 * never read into the result, so a mistyped pairing code or a prompt cannot leak through an error. INVALID_REQUEST is kept only for input that is not
 * a recognisable message at all.
 */
function parseMessage(raw: unknown): ParseOutcome {
  if (!isPlainObject(raw)) return { code: 'INVALID_REQUEST', fields: [{ field: '(message)', reason: 'WRONG_TYPE' }] };
  const type = raw.type;
  if (typeof type !== 'string' || !Object.prototype.hasOwnProperty.call(EXPECTED_KEYS, type)) return { code: 'INVALID_REQUEST', fields: [{ field: 'type', reason: type === undefined ? 'MISSING' : 'NOT_ALLOWED' }] };
  const expected = EXPECTED_KEYS[type as PanelMessage['type']];
  const issues: FieldIssue[] = [];
  const add = (field: string, reason: FieldReason | undefined): void => { if (reason !== undefined) issues.push({ field, reason }); };
  for (const k of expected) if (!Object.prototype.hasOwnProperty.call(raw, k)) add(k, 'MISSING');
  for (const k of Object.keys(raw)) if (!expected.includes(k)) add(k, 'UNEXPECTED_FIELD');
  const bad = (): ParseOutcome => ({ code: 'INVALID_FIELD', fields: sanitizeFieldIssues(issues) });
  if (issues.length > 0) return bad();

  const idIssue = (v: unknown) => strIssue(v, ID_PATTERN);
  const secretIssue = (v: unknown) => strIssue(v, SECRET_PATTERN);
  const boolIssue = (v: unknown): FieldReason | undefined => (typeof v === 'boolean' ? undefined : 'WRONG_TYPE');

  switch (type) {
    case 'PAIR': {
      const { port, challengeId, code } = raw;
      add('port', typeof port !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(port) || port < 1 || port > 65535 ? 'OUT_OF_RANGE' : undefined);
      add('challengeId', idIssue(challengeId));
      add('code', secretIssue(code));
      return issues.length > 0 ? bad() : { m: { type, port: port as number, challengeId: challengeId as string, code: code as string } };
    }
    case 'PREPARE': {
      const { projectId, pluginId, operationId, prompt } = raw;
      add('projectId', idIssue(projectId)); add('pluginId', idIssue(pluginId)); add('operationId', idIssue(operationId));
      // The prompt is exact user text (line breaks, code fences, any Unicode). Only size, emptiness and well-formedness are checked here;
      // the daemon applies the per-operation byte ceiling (16384 by default, up to 32768 for stdin operations) and the 64 KiB body limit.
      if (typeof prompt !== 'string') add('prompt', 'WRONG_TYPE');
      else if (prompt.trim().length === 0) add('prompt', 'EMPTY');
      else if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(prompt)) add('prompt', 'BAD_FORMAT');
      else if (new TextEncoder().encode(prompt).length > PROMPT_MAX_UTF8_BYTES_STDIN_V1) add('prompt', 'TOO_LONG');
      return issues.length > 0 ? bad() : { m: { type, projectId: projectId as string, pluginId: pluginId as string, operationId: operationId as string, prompt: prompt as string } };
    }
    case 'CAPTURE': {
      const { tabId, userActivation } = raw;
      add('tabId', typeof tabId !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(tabId) || tabId < 0 || tabId > 0x7fffffff ? 'OUT_OF_RANGE' : undefined);
      add('userActivation', boolIssue(userActivation));
      return issues.length > 0 ? bad() : { m: { type, tabId: tabId as number, userActivation: userActivation as boolean } };
    }
    case 'GET_CAPTURE':
      return { m: { type } };
    case 'DISPATCH': {
      const { captureId, projectId, pluginId, operationId } = raw;
      add('captureId', idIssue(captureId)); add('projectId', idIssue(projectId)); add('pluginId', idIssue(pluginId)); add('operationId', idIssue(operationId));
      return issues.length > 0 ? bad() : { m: { type, captureId: captureId as string, projectId: projectId as string, pluginId: pluginId as string, operationId: operationId as string } };
    }
    case 'PREPARE_RETURN': {
      add('runId', idIssue(raw.runId));
      return issues.length > 0 ? bad() : { m: { type, runId: raw.runId as string } };
    }
    case 'GET_RETURN':
      return { m: { type } };
    case 'INSERT_RETURN': {
      const { returnId, userActivation } = raw;
      add('returnId', typeof returnId !== 'string' ? 'WRONG_TYPE' : !/^ret\.[a-f0-9]{32}$/.test(returnId) ? 'BAD_FORMAT' : undefined);
      add('userActivation', boolIssue(userActivation));
      return issues.length > 0 ? bad() : { m: { type, returnId: returnId as string, userActivation: userActivation as boolean } };
    }
    case 'GET_STATUS': {
      add('runId', idIssue(raw.runId));
      return issues.length > 0 ? bad() : { m: { type, runId: raw.runId as string } };
    }
    case 'APPROVE': {
      add('runId', idIssue(raw.runId)); add('approvalId', idIssue(raw.approvalId)); add('approvalCode', secretIssue(raw.approvalCode));
      return issues.length > 0 ? bad() : { m: { type, runId: raw.runId as string, approvalId: raw.approvalId as string, approvalCode: raw.approvalCode as string } };
    }
    case 'CANCEL': {
      const { runId, reason } = raw;
      add('runId', idIssue(runId));
      let trimmed = '';
      if (typeof reason !== 'string') add('reason', 'WRONG_TYPE');
      else {
        trimmed = reason.trim();
        add('reason', trimmed.length < 1 ? 'EMPTY' : trimmed.length > 128 ? 'TOO_LONG' : CONTROL_CHARS.test(trimmed) ? 'BAD_FORMAT' : undefined);
      }
      return issues.length > 0 ? bad() : { m: { type, runId: runId as string, reason: trimmed } };
    }
    case 'DISCONNECT':
      return { m: { type } };
    case 'GET_DIAGNOSTICS':
      return { m: { type } };
    default:
      return { code: 'INVALID_REQUEST', fields: [{ field: 'type', reason: 'NOT_ALLOWED' }] };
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
  | { kind: 'failure'; code: ErrorCode; extra: FailExtra };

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

/** `/v1/runs/<id>/status` -> `/v1/runs/:runId/status`: a stable route label for logs, with no run id in it. */
const routeLabel = (path: string): string => path.replace(/^\/v1\/runs\/(?!prepare(?:\/|$))[^/]+/, '/v1/runs/:runId');

async function http(corr: string, endpoint: string, method: 'GET' | 'POST', path: string, bearer: string | undefined, body?: unknown): Promise<HttpResult> {
  const t0 = Date.now();
  const op = `${method} ${routeLabel(path)}`;
  const port = Number(new URL(endpoint).port) || 0;
  const fl = (code: ErrorCode, note?: string): HttpResult => {
    wlog('ERROR', 'TRANSPORT', op, code, { correlationId: corr, outcome: 'FAILED', elapsedMs: Date.now() - t0, meta: { port } });
    return { kind: 'failure', code, extra: { component: 'TRANSPORT', ...(note ? { note } : {}) } };
  };
  const headers: Record<string, string> = { accept: 'application/json', [CORRELATION_HEADER]: corr };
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
    return name === 'TimeoutError' || name === 'AbortError' ? fl('DAEMON_TIMEOUT', `PORT=${port}`) : fl('DAEMON_UNREACHABLE', `PORT=${port}`);
  }
  if (res.redirected || !res.url.startsWith(`${endpoint}/`)) return fl('UNEXPECTED_RESPONSE', 'REDIRECT_OR_FOREIGN_URL');
  let text: string | undefined;
  try {
    text = await readCapped(res);
  } catch (e) {
    const name = (e as { name?: string } | null)?.name;
    return name === 'TimeoutError' || name === 'AbortError' ? fl('DAEMON_TIMEOUT', `PORT=${port}`) : fl('DAEMON_UNREACHABLE', `PORT=${port}`);
  }
  if (text === undefined || !(res.headers.get('content-type') ?? '').toLowerCase().startsWith('application/json')) return fl('UNEXPECTED_RESPONSE', `NOT_A_DAEMON_RESPONSE PORT=${port}`);
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return fl('UNEXPECTED_RESPONSE', `NOT_A_DAEMON_RESPONSE PORT=${port}`);
  }
  const echoed = validCorrelationId(res.headers.get(CORRELATION_HEADER));
  wlog(res.status >= 500 ? 'ERROR' : res.status >= 400 ? 'WARN' : 'INFO', 'TRANSPORT', op, 'HTTP_RESPONSE', {
    correlationId: corr, outcome: res.status < 400 ? 'OK' : 'FAILED', elapsedMs: Date.now() - t0,
    meta: { status: res.status, port, daemonCorrelation: echoed === undefined ? 'ABSENT' : echoed === corr ? 'MATCH' : 'MISMATCH' },
  });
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
  // The daemon's typed code is preserved when allowlisted; its safe field-level detail (names + fixed reasons) rides along. Free text is never forwarded.
  const fields = isPlainObject(r.json) && isPlainObject(r.json.error) ? sanitizeFieldIssues(r.json.error.fields) : [];
  const extra: FailExtra = { httpStatus: r.status, ...(fields.length > 0 ? { fields } : {}) };
  if (typeof err === 'string' && FORWARDED_CODES.has(err)) return fail(err as ErrorCode, extra);
  return fail(statusToCode(r.status), extra);
}

function authedSession(): Session | undefined {
  if (!session) return undefined;
  if (session.expiresAtMs <= Date.now()) {
    session = undefined;
    sessionEnd = 'EXPIRED';
    return undefined;
  }
  return session;
}

/**
 * A rejected bearer ends the session at once (fail closed). An origin refusal fails that one request but
 * keeps the session: it does not show the bearer is bad, and the bearer only ever goes to the pinned endpoint.
 */
function dropSessionIfRejected(s: Session, reply: Reply): void {
  if (!reply.ok && reply.code === 'UNAUTHENTICATED' && session === s) { session = undefined; sessionEnd = 'REJECTED_BY_DAEMON'; }
}

const runPath = (runId: string): string => `/v1/runs/${encodeURIComponent(runId)}`;

async function pair(m: Extract<PanelMessage, { type: 'PAIR' }>, corr: string): Promise<Reply> {
  session = undefined; // pairing always starts from nothing: no bearer can follow the user to a new endpoint
  const endpoint = `http://127.0.0.1:${m.port}`;
  const r = await http(corr, endpoint, 'POST', '/v1/pairing/complete', undefined, {
    schemaVersion: SCHEMA_VERSION_V1,
    challengeId: m.challengeId,
    code: m.code,
  });
  if (r.kind === 'failure') return fail(r.code, r.extra);
  if (r.status !== 200) return errorFrom(r);
  const parsed = PairCompleteResponseV1Schema.safeParse(r.json);
  if (!parsed.success) return fail('UNEXPECTED_RESPONSE');
  const expiresAtMs = Date.parse(parsed.data.expiresAt);
  if (parsed.data.pairedOrigin !== ownOrigin() || !BEARER_PATTERN.test(parsed.data.bearerToken) || !(expiresAtMs > Date.now())) {
    return fail('UNEXPECTED_RESPONSE');
  }
  session = { endpoint, port: m.port, bearer: parsed.data.bearerToken, expiresAtMs };
  everPaired = true;
  sessionEnd = undefined;
  return { ok: true, type: 'PAIRED', port: m.port, expiresAt: parsed.data.expiresAt };
}

async function prepare(m: Extract<PanelMessage, { type: 'PREPARE' }>, corr: string): Promise<Reply> {
  return sendPrepare(m.projectId, m.pluginId, m.operationId, m.prompt, corr);
}

async function sendPrepare(projectId: string, pluginId: string, operationId: string, prompt: string, corr: string): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const requestId = `req.${crypto.randomUUID()}`;
  const r = await http(corr, s.endpoint, 'POST', '/v1/runs/prepare', s.bearer, {
    schemaVersion: SCHEMA_VERSION_V1,
    requestId,
    projectId,
    pluginId,
    operationId,
    idempotencyKey: `idem.${crypto.randomUUID()}`,
    params: { prompt },
    requestedAt: new Date().toISOString(),
    requiresUserApproval: true,
  });
  if (r.kind === 'failure') return fail(r.code, r.extra);
  if (r.status !== 200 && r.status !== 202) { const e = errorFrom(r); dropSessionIfRejected(s, e); return e; }
  const parsed = PrepareIntentResponseV1Schema.safeParse(r.json);
  if (!parsed.success || parsed.data.requestId !== requestId) return fail('UNEXPECTED_RESPONSE');
  return { ok: true, type: 'PREPARED', runId: parsed.data.runId, lifecycleState: parsed.data.lifecycleState, duplicate: parsed.data.duplicate };
}

// ---------------------------------------------------------------------------
// Selected-text departure (SW-055): CAPTURE -> PREVIEW (GET_CAPTURE) -> DISPATCH, each a separate explicit message.
// The snapshot lives ONLY in worker memory (a suspended worker loses it: fail closed). The panel can never supply or alter the text.
// ---------------------------------------------------------------------------

export interface CaptureView {
  readonly captureId: string;
  readonly text: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly source: string;
  readonly capturedAt: string;
  readonly expiresAt: string;
  readonly state: 'CAPTURED' | 'DISPATCHED';
  /** What the bytes ARE: the rendered text of the user's DOM selection. NOT the assistant's original Markdown source. */
  readonly fidelity: 'CAPTURED_RENDERED_TEXT';
  /** Nothing proves the selected node is an assistant message; the user's explicit action is the only attestation. */
  readonly attestation: 'USER_ATTESTED_ONLY';
  readonly warnings: readonly string[];
}

interface Snapshot extends CaptureView {
  readonly tabId: number;
  readonly windowId: number;
  readonly documentId: string;
  readonly nonce: string;
  readonly expiresAtMs: number;
  consumed: boolean;
}

let held: Snapshot | undefined;

interface PageResult {
  ok: boolean;
  code?: string;
  text?: string;
  href?: string;
  origin?: string;
  nonce?: string;
  isTop?: boolean;
}

/**
 * Runs INSIDE the target page's isolated world (serialised by Chrome; it must be self-contained). Returns the exact selection string and
 * the document identity (a per-document random nonce kept in the isolated world: a new document, including after navigation, has a new one).
 * It refuses empty, ambiguous, editable, hidden and non-top-frame selections. It never modifies the page or the selection.
 */
function captureInPage(): PageResult {
  const w = window as unknown as Record<string, unknown>;
  if (typeof w.__centcomDocNonce !== 'string') w.__centcomDocNonce = crypto.randomUUID();
  const base = { href: location.href, origin: location.origin, nonce: w.__centcomDocNonce as string, isTop: window === window.top };
  if (!base.isTop) return { ok: false, code: 'NOT_TOP_FRAME', ...base };
  const sel = window.getSelection();
  if (!sel || sel.rangeCount === 0 || sel.isCollapsed) return { ok: false, code: 'EMPTY_SELECTION', ...base };
  if (sel.rangeCount !== 1) return { ok: false, code: 'AMBIGUOUS_SELECTION', ...base };
  const text = sel.toString();
  if (text.trim().length === 0) return { ok: false, code: 'EMPTY_SELECTION', ...base };
  const range = sel.getRangeAt(0);
  for (const n of [sel.anchorNode, sel.focusNode, range.commonAncestorContainer]) {
    const el = n === null ? null : n.nodeType === 1 ? (n as Element) : n.parentElement;
    if (el === null) return { ok: false, code: 'AMBIGUOUS_SELECTION', ...base };
    if (el.closest('input,textarea,select,[contenteditable=""],[contenteditable="true"],[contenteditable="plaintext-only"]') !== null || (el as HTMLElement).isContentEditable) {
      return { ok: false, code: 'EDITABLE_SELECTION', ...base };
    }
  }
  const host = range.commonAncestorContainer.nodeType === 1 ? (range.commonAncestorContainer as Element) : range.commonAncestorContainer.parentElement;
  if (host === null || host.getClientRects().length === 0 || getComputedStyle(host).visibility === 'hidden') return { ok: false, code: 'HIDDEN_SELECTION', ...base };
  return { ok: true, text, ...base };
}

const toHex = (buf: ArrayBuffer): string => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

function viewOf(s: Snapshot): CaptureView {
  return { captureId: s.captureId, text: s.text, sha256: s.sha256, bytes: s.bytes, source: s.source, capturedAt: s.capturedAt, expiresAt: s.expiresAt, state: s.consumed ? 'DISPATCHED' : 'CAPTURED', fidelity: s.fidelity, attestation: s.attestation, warnings: s.warnings };
}

const originOfUrl = (u: unknown): string | undefined => {
  if (typeof u !== 'string') return undefined;
  try { const p = new URL(u); return p.username === '' && p.password === '' && p.hash === '' ? p.origin : undefined; } catch { return undefined; }
};

/** The target must be an allowlisted top-level tab that is the active tab right now. Returns the tab or a refusal. */
async function targetTab(tabId: number): Promise<{ tab: chrome.tabs.Tab; origin: string } | Reply> {
  let tab: chrome.tabs.Tab;
  try { tab = await chrome.tabs.get(tabId); } catch { return fail('TAB_UNAVAILABLE'); }
  // Without a per-tab activeTab grant (or a host permission) Chrome withholds tab.url entirely. That is "access not granted", not a foreign
  // origin: still fail closed (nothing is injected) but say so, so the operator re-invokes the extension on this tab instead of chasing the allowlist.
  if (tab.url === undefined) return fail('TAB_ACCESS_NOT_GRANTED');
  const origin = originOfUrl(tab.url);
  if (origin === undefined || !captureOrigins().includes(origin)) return fail('ORIGIN_NOT_ALLOWED');
  if (tab.active !== true) return fail('TAB_NOT_ACTIVE');
  return { tab, origin };
}

async function inject(tabId: number): Promise<{ result: PageResult; documentId: string; frameId: number } | Reply> {
  let out: Array<{ result?: unknown; documentId?: string; frameId?: number }>;
  try {
    out = await chrome.scripting.executeScript({ target: { tabId, allFrames: false }, func: captureInPage, world: 'ISOLATED' }) as typeof out;
  } catch { return fail('CAPTURE_NOT_PERMITTED'); } // no activeTab/host grant for this tab: fail closed
  if (!Array.isArray(out) || out.length !== 1 || out[0].frameId !== 0 || typeof out[0].documentId !== 'string' || !isPlainObject(out[0].result)) return fail('CAPTURE_NOT_PERMITTED');
  return { result: out[0].result as unknown as PageResult, documentId: out[0].documentId, frameId: 0 };
}

const PAGE_CODES: ReadonlySet<string> = new Set(['EMPTY_SELECTION', 'AMBIGUOUS_SELECTION', 'EDITABLE_SELECTION', 'HIDDEN_SELECTION', 'NOT_TOP_FRAME']);

async function capture(m: Extract<PanelMessage, { type: 'CAPTURE' }>): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION');
  held = undefined; // a new capture attempt always discards the previous snapshot
  const t = await targetTab(m.tabId);
  if ('ok' in t) return t;
  const injected = await inject(m.tabId);
  if ('ok' in injected) return injected;
  const r = injected.result;
  if (r.ok !== true) return fail(typeof r.code === 'string' && PAGE_CODES.has(r.code) ? (r.code as ErrorCode) : 'CAPTURE_NOT_PERMITTED');
  if (typeof r.text !== 'string' || typeof r.href !== 'string' || typeof r.nonce !== 'string' || r.isTop !== true || originOfUrl(r.href) !== t.origin || r.href !== t.tab.url) return fail('DOCUMENT_CHANGED');
  const bytes = new TextEncoder().encode(r.text);
  if (bytes.length > CAPTURE_MAX_BYTES) return fail('SELECTION_TOO_LARGE');
  const now = Date.now();
  const snap: Snapshot = {
    captureId: `cap.${crypto.randomUUID()}`, text: r.text, sha256: toHex(await crypto.subtle.digest('SHA-256', bytes)), bytes: bytes.length,
    source: r.href, capturedAt: new Date(now).toISOString(), expiresAt: new Date(now + CAPTURE_TTL_MS).toISOString(), state: 'CAPTURED',
    fidelity: 'CAPTURED_RENDERED_TEXT', attestation: 'USER_ATTESTED_ONLY',
    warnings: ['RENDERED_TEXT_NOT_SOURCE_MARKDOWN: code fences or formatting in the original message may not be present in the captured text', 'USER_ATTESTED_ONLY: the page is not verified to be an assistant message'],
    tabId: m.tabId, windowId: t.tab.windowId, documentId: injected.documentId, nonce: r.nonce, expiresAtMs: now + CAPTURE_TTL_MS, consumed: false,
  };
  held = snap;
  return { ok: true, type: 'CAPTURED', view: viewOf(snap) };
}

function getCapture(): Reply {
  if (held && held.expiresAtMs <= Date.now()) held = undefined;
  return held ? { ok: true, type: 'CAPTURED', view: viewOf(held) } : { ok: true, type: 'NO_CAPTURE_HELD' };
}

async function dispatchCapture(m: Extract<PanelMessage, { type: 'DISPATCH' }>, corr: string): Promise<Reply> {
  const snap = held;
  if (!snap || snap.captureId !== m.captureId) return fail('NO_CAPTURE');
  if (snap.consumed) return fail('ALREADY_DISPATCHED');
  if (snap.expiresAtMs <= Date.now()) { held = undefined; return fail('CAPTURE_EXPIRED'); }
  if (!authedSession()) return fail('NOT_PAIRED');
  // Revalidate against the SAME tab, window, document, URL and exact selection. Anything changed or unverifiable needs a fresh capture.
  const t = await targetTab(snap.tabId);
  if ('ok' in t) return !t.ok && t.code === 'TAB_NOT_ACTIVE' ? fail('TAB_CHANGED') : t;
  if (t.tab.windowId !== snap.windowId || t.tab.url !== snap.source) return fail('TAB_CHANGED');
  const now = await inject(snap.tabId);
  if ('ok' in now) return now;
  if (now.documentId !== snap.documentId || now.result.nonce !== snap.nonce || now.result.href !== snap.source) return fail('DOCUMENT_CHANGED');
  if (now.result.ok !== true || now.result.text !== snap.text) return fail('SELECTION_CHANGED');
  if (snap.consumed) return fail('ALREADY_DISPATCHED'); // re-checked after the awaits above
  snap.consumed = true; // spent BEFORE the network call: a lost reply can never become a second durable intent
  const reply = await sendPrepare(m.projectId, m.pluginId, m.operationId, snap.text, corr);
  if (reply.ok && reply.type === 'PREPARED') {
    // B05: remember WHICH tab/document this run departed from, in worker memory only, so a later return can be inserted nowhere else.
    rememberOrigin(reply.runId, { tabId: snap.tabId, windowId: snap.windowId, documentId: snap.documentId, nonce: snap.nonce, source: snap.source, atMs: Date.now() });
    return { ...reply, captureSha256: snap.sha256 };
  }
  return reply;
}

// ---------------------------------------------------------------------------
// Immutable final-text return (SW-058, B05): PREPARE_RETURN -> preview (GET_RETURN) -> INSERT_RETURN, each a separate explicit message.
// The text comes ONLY from the daemon's snapshot of the run, never from the panel or the page. It is inserted ONLY into the composer of the
// tab/document the run departed from, as a DRAFT; this worker never submits, never presses Enter and never clicks anything on the page.
// ---------------------------------------------------------------------------

interface OriginBinding {
  readonly tabId: number;
  readonly windowId: number;
  readonly documentId: string;
  readonly nonce: string;
  readonly source: string;
  readonly atMs: number;
}
const ORIGIN_TTL_MS = 30 * 60_000;
const MAX_ORIGINS = 8;
const origins = new Map<string, OriginBinding>();
function rememberOrigin(runId: string, b: OriginBinding): void {
  origins.set(runId, b);
  while (origins.size > MAX_ORIGINS) origins.delete(origins.keys().next().value as string);
}

export interface ReturnView {
  readonly returnId: string;
  readonly runId: string;
  readonly text: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly source: string;
  readonly state: 'PREPARED' | 'INSERTED';
  readonly provenance: 'RUN_FINAL_MESSAGE_AGENT_REPORTED';
  readonly warnings: readonly string[];
}
export interface InsertReceipt {
  readonly returnId: string;
  readonly runId: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly insertionMode: 'DOM_TEXTAREA';
  /** Which editor class took the draft (all are DOM writes of literal text, read back after the editor settled; PROSEMIRROR is the validated chatgpt.com composer shape). */
  readonly editor: 'TEXTAREA' | 'CONTENTEDITABLE' | 'PROSEMIRROR';
  readonly readback: 'MATCH';
  /** The extension never submits. USER_SUBMITTED is something only the user can do and this worker never observes. */
  readonly submission: 'NOT_SUBMITTED_BY_EXTENSION';
}
interface HeldReturn extends ReturnView {
  readonly binding: OriginBinding;
  state: 'PREPARED' | 'INSERTED';
}
let heldReturn: HeldReturn | undefined;

const toReturnView = (h: HeldReturn): ReturnView => ({ returnId: h.returnId, runId: h.runId, text: h.text, sha256: h.sha256, bytes: h.bytes, source: h.source, state: h.state, provenance: h.provenance, warnings: h.warnings });

/** Asks the daemon for the (idempotent) immutable snapshot and verifies it locally: same run, same digest, same byte length. */
async function fetchReturn(s: Session, runId: string, corr: string): Promise<{ snap: ReturnView } | Reply> {
  const r = await http(corr, s.endpoint, 'POST', `${runPath(runId)}/return`, s.bearer, { schemaVersion: SCHEMA_VERSION_V1 });
  if (r.kind === 'failure') return fail(r.code, r.extra);
  if (r.status !== 200 && r.status !== 201) { const e = errorFrom(r); dropSessionIfRejected(s, e); return e; }
  const parsed = ReturnSnapshotResponseV1Schema.safeParse(r.json);
  if (!parsed.success || parsed.data.runId !== runId) return fail('UNEXPECTED_RESPONSE');
  const bytes = new TextEncoder().encode(parsed.data.text);
  if (bytes.length !== parsed.data.bytes || toHex(await crypto.subtle.digest('SHA-256', bytes)) !== parsed.data.sha256) return fail('UNEXPECTED_RESPONSE'); // digest-checked before it is held or shown
  return { snap: { returnId: parsed.data.returnId, runId, text: parsed.data.text, sha256: parsed.data.sha256, bytes: parsed.data.bytes, source: '', state: 'PREPARED', provenance: parsed.data.provenance, warnings: [] } };
}

async function prepareReturn(m: Extract<PanelMessage, { type: 'PREPARE_RETURN' }>, corr: string): Promise<Reply> {
  heldReturn = undefined; // a new preparation always discards the previous one
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const binding = origins.get(m.runId);
  if (!binding || binding.atMs + ORIGIN_TTL_MS <= Date.now()) { origins.delete(m.runId); return fail('NO_ORIGIN_BINDING'); } // only runs dispatched from a captured tab, and only while this worker remembers it
  const f = await fetchReturn(s, m.runId, corr);
  if ('ok' in f) return f;
  heldReturn = {
    ...f.snap, source: binding.source, state: 'PREPARED', binding,
    warnings: ['AGENT_REPORTED_TEXT: the final message is what the agent said it produced; it is not verified output and not original Markdown source'],
  };
  return { ok: true, type: 'RETURN_PREPARED', view: toReturnView(heldReturn) };
}

function getReturn(): Reply {
  return heldReturn ? { ok: true, type: 'RETURN_PREPARED', view: toReturnView(heldReturn) } : { ok: true, type: 'NO_RETURN_HELD' };
}

const INSERT_CODES: ReadonlySet<string> = new Set(['NOT_TOP_FRAME', 'DOCUMENT_CHANGED', 'COMPOSER_UNAVAILABLE', 'COMPOSER_AMBIGUOUS', 'COMPOSER_UNSUPPORTED', 'COMPOSER_NOT_EMPTY', 'READBACK_MISMATCH']);

async function insertReturn(m: Extract<PanelMessage, { type: 'INSERT_RETURN' }>, corr: string): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION'); // a contemporaneous deliberate click, as for capture
  const h = heldReturn;
  if (!h || h.returnId !== m.returnId) return fail('NO_RETURN');
  if (h.state === 'INSERTED') return fail('ALREADY_INSERTED');
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  if (h.binding.atMs + ORIGIN_TTL_MS <= Date.now()) { heldReturn = undefined; return fail('RETURN_EXPIRED'); }
  // 1. the daemon must still serve exactly these bytes to this paired, still-granted requester (revoked bearer/grant, tampered or changed snapshot => refuse)
  const f = await fetchReturn(s, h.runId, corr);
  if ('ok' in f) return f;
  if (f.snap.returnId !== h.returnId || f.snap.sha256 !== h.sha256 || f.snap.text !== h.text) return fail('RETURN_CHANGED');
  // 2. the SAME tab, window and URL, still allowlisted and still the active tab, right now
  const t = await targetTab(h.binding.tabId);
  if ('ok' in t) return !t.ok && t.code === 'TAB_NOT_ACTIVE' ? fail('TAB_CHANGED') : t;
  if (t.tab.windowId !== h.binding.windowId || t.tab.url !== h.binding.source) return fail('TAB_CHANGED');
  // 3. insert into that document only (the page function re-checks the per-document nonce BEFORE changing anything) and read the draft back
  let out: Array<{ result?: unknown; frameId?: number; documentId?: string }>;
  try {
    out = await chrome.scripting.executeScript({ target: { tabId: h.binding.tabId, allFrames: false }, func: insertInPage, args: [h.text, h.binding.nonce], world: 'ISOLATED' }) as typeof out;
  } catch { return fail('INSERT_NOT_PERMITTED'); }
  if (!Array.isArray(out) || out.length !== 1 || out[0].frameId !== 0 || typeof out[0].documentId !== 'string' || !isPlainObject(out[0].result)) return fail('INSERT_FAILED');
  const r = out[0].result as { ok?: unknown; code?: unknown; readback?: unknown; editor?: unknown; restored?: unknown; detail?: unknown };
  if (r.ok !== true) {
    // fixed-vocabulary, count-only facts from the page function; anything else is dropped (never page text)
    const parts: string[] = [];
    if (typeof r.detail === 'string' && /^[A-Z_]{1,32}(=\d{1,3})?$/.test(r.detail)) parts.push(r.detail);
    if (r.restored === true) parts.push('DRAFT_RESTORED'); else if (r.restored === false) parts.push('DRAFT_NOT_RESTORED_CHECK_COMPOSER');
    return fail(typeof r.code === 'string' && INSERT_CODES.has(r.code) ? (r.code as ErrorCode) : 'INSERT_FAILED', parts.length ? { component: 'SNAPSHOT', note: parts.join(' ') } : undefined);
  }
  // INSERTED is claimed only after the draft read back byte-for-byte, in the document the run departed from
  if (r.readback !== h.text || out[0].documentId !== h.binding.documentId) return fail('READBACK_MISMATCH');
  if (r.editor !== 'TEXTAREA' && r.editor !== 'CONTENTEDITABLE' && r.editor !== 'PROSEMIRROR') return fail('INSERT_FAILED');
  h.state = 'INSERTED';
  const nowIso = new Date().toISOString();
  const cargo = ReturnCargoV1Schema.safeParse({ schemaVersion: SCHEMA_VERSION_V1, shipmentId: `ship.${h.returnId}`, runId: h.runId, conversationId: h.binding.source, userApproved: true, markdownSnippet: h.text, selectedArtifactIds: [], generatedAt: nowIso });
  const insertion = cargo.success ? ComposerInsertionV1Schema.safeParse({ schemaVersion: SCHEMA_VERSION_V1, cargo: cargo.data, insertionMode: 'DOM_TEXTAREA', status: 'INSERTED', timestamp: nowIso }) : cargo;
  if (!insertion.success) return fail('INTERNAL_ERROR');
  return { ok: true, type: 'INSERTED', receipt: { returnId: h.returnId, runId: h.runId, sha256: h.sha256, bytes: h.bytes, insertionMode: 'DOM_TEXTAREA', editor: r.editor, readback: 'MATCH', submission: 'NOT_SUBMITTED_BY_EXTENSION' } };
}

async function getStatus(m: Extract<PanelMessage, { type: 'GET_STATUS' }>, corr: string): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  // POST, not GET: Chromium attaches the exact extension Origin to a JSON POST but never to an extension GET.
  const r = await http(corr, s.endpoint, 'POST', `${runPath(m.runId)}/status`, s.bearer, { schemaVersion: SCHEMA_VERSION_V1 });
  if (r.kind === 'failure') return fail(r.code, r.extra);
  if (r.status !== 200) { const e = errorFrom(r); dropSessionIfRejected(s, e); return e; }
  const parsed = RunStatusResponseV1Schema.safeParse(r.json);
  if (!parsed.success || parsed.data.runId !== m.runId) return fail('UNEXPECTED_RESPONSE');
  return { ok: true, type: 'STATUS', runId: parsed.data.runId, lifecycleState: parsed.data.lifecycleState, updatedAt: parsed.data.updatedAt };
}

async function decide(runId: string, action: 'approve' | 'cancel', body: Record<string, unknown>, corr: string): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const r = await http(corr, s.endpoint, 'POST', `${runPath(runId)}/${action}`, s.bearer, { schemaVersion: SCHEMA_VERSION_V1, ...body });
  if (r.kind === 'failure') return fail(r.code, r.extra);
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

function diagnosticsExport(): string {
  let version = 'unknown';
  try { version = (chrome.runtime as unknown as { getManifest?: () => { version?: string } }).getManifest?.().version ?? 'unknown'; } catch { /* not available */ }
  const head = [
    '# my-centcom extension diagnostics (redacted: no secrets, codes, tokens, prompts, page text or paths)',
    `extensionVersion=${version} workerStartedAt=${workerStartedAt} exportedAt=${new Date().toISOString()}`,
    `paired=${session !== undefined && session.expiresAtMs > Date.now()}${session ? ` port=${session.port} sessionExpiresAt=${new Date(session.expiresAtMs).toISOString()}` : ''} everPairedThisWorkerRun=${everPaired}${sessionEnd ? ` lastSessionEnd=${sessionEnd}` : ''}`,
    `heldCapture=${held !== undefined} heldReturn=${heldReturn !== undefined} knownRunOrigins=${origins.size} events=${diagRing.length}`,
  ];
  return [...head, ...diagRing.map(formatDiagEvent)].join('\n');
}

/** Turns an internal failure into the public, correlated, actionable one. The typed code is never replaced. */
function finalize(r: Reply, type: string, corr: string): Reply {
  if (r.ok) return r;
  let note = r._x?.note;
  if (r.code === 'NOT_PAIRED') {
    note = sessionEnd === 'EXPIRED' ? 'PAIRING_EXPIRED' : sessionEnd === 'REJECTED_BY_DAEMON' ? 'DAEMON_REJECTED_THE_SESSION' : sessionEnd === 'DISCONNECTED' ? 'DISCONNECTED_BY_USER'
      : everPaired ? 'NO_ACTIVE_SESSION' : `NEVER_PAIRED_SINCE_WORKER_START=${workerStartedAt}`;
  }
  const diag = describeFailure({
    operation: OPERATION_LABELS[type] ?? type, code: r.code, correlationId: corr, fields: r._x?.fields, httpStatus: r._x?.httpStatus, component: r._x?.component, note,
  });
  wlog(r.code === 'INTERNAL_ERROR' || r.code === 'SERVER_ERROR' ? 'ERROR' : 'WARN', diag.component, type, r.code, {
    correlationId: corr, outcome: 'FAILED', meta: { ...(diag.fields ? { fields: diag.fields.map((f) => `${f.field}:${f.reason}`).join(',') } : {}), ...(diag.httpStatus ? { status: diag.httpStatus } : {}), ...(diag.note ? { note: diag.note } : {}) },
  });
  return { ok: false, code: r.code, diag };
}

export async function handleMessage(raw: unknown, sender: chrome.runtime.MessageSender | undefined): Promise<Reply> {
  const corr = newCorrelationId();
  const t0 = Date.now();
  const type = isPlainObject(raw) && typeof raw.type === 'string' && Object.prototype.hasOwnProperty.call(EXPECTED_KEYS, raw.type) ? raw.type : '(unknown)';
  let out: Reply;
  try {
    out = await route(raw, sender, corr);
  } catch {
    out = fail('INTERNAL_ERROR'); // an unknown failure is never disguised as a validation or permission problem
  }
  if (out.ok) wlog(type === 'GET_STATUS' || type === 'GET_CAPTURE' || type === 'GET_RETURN' || type === 'GET_DIAGNOSTICS' ? 'DEBUG' : 'INFO', 'WORKER', type, out.type, { correlationId: corr, outcome: 'OK', elapsedMs: Date.now() - t0 });
  return finalize(out, type, corr);
}

async function route(raw: unknown, sender: chrome.runtime.MessageSender | undefined, corr: string): Promise<Reply> {
  if (!senderAllowed(sender)) return fail('SENDER_DENIED');
  const parsed = parseMessage(raw);
  if (!('m' in parsed)) return fail(parsed.code, { fields: parsed.fields });
  const m = parsed.m;
  if (m.type === 'DISCONNECT') {
    session = undefined;
    sessionEnd = 'DISCONNECTED';
    heldReturn = undefined; origins.clear();
    return { ok: true, type: 'DISCONNECTED' };
  }
  if (m.type === 'GET_DIAGNOSTICS') return { ok: true, type: 'DIAGNOSTICS', text: diagnosticsExport(), count: diagRing.length };
  if (m.type === 'GET_STATUS') return getStatus(m, corr); // read-only; may overlap with other calls
  if (m.type === 'GET_CAPTURE') return getCapture(); // read-only preview of the held snapshot
  if (m.type === 'GET_RETURN') return getReturn(); // read-only preview of the held return snapshot
  // Pairing and decisions are serialised: one in flight at a time, never auto-retried.
  if (busy) return fail('BUSY');
  busy = true;
  try {
    if (m.type === 'PAIR') return await pair(m, corr);
    if (m.type === 'PREPARE') return await prepare(m, corr);
    if (m.type === 'CAPTURE') return await capture(m);
    if (m.type === 'DISPATCH') return await dispatchCapture(m, corr);
    if (m.type === 'PREPARE_RETURN') return await prepareReturn(m, corr);
    if (m.type === 'INSERT_RETURN') return await insertReturn(m, corr);
    if (m.type === 'APPROVE') return await decide(m.runId, 'approve', { approvalId: m.approvalId, approvalCode: m.approvalCode }, corr);
    return await decide(m.runId, 'cancel', { reason: m.reason }, corr);
  } finally {
    busy = false;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse, () => sendResponse(fail('INTERNAL_ERROR')));
  return true; // asynchronous response
});

// The panel is opened from the toolbar action's onClicked handler, NOT with openPanelOnActionClick. Executing the action on a tab is what grants
// activeTab for THAT tab (its url and one-shot scripting), and the extension holds no standing host permission for the capture origin. A panel
// opened any other way (Chrome's side-panel menu) carries no grant, and CAPTURE then fails closed with TAB_ACCESS_NOT_GRANTED.
try {
  void chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(() => undefined);
  chrome.action.onClicked.addListener((tab) => {
    if (typeof tab?.id === 'number') void chrome.sidePanel.open({ tabId: tab.id }).catch(() => undefined);
  });
} catch {
  /* sidePanel/action unavailable */
}
