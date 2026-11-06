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

// Capture allowlist (SW-055). Production: exactly the ChatGPT web origin. A test build may add ONE explicit origin through the build-time
// define below (apps/extension/scripts/build.mjs --capture-test-origin, secure test builds only); there is no runtime or message-driven way
// to add an origin, and no wildcard.
declare const __CAPTURE_ORIGINS__: readonly string[] | undefined;
const captureOrigins = (): readonly string[] => (typeof __CAPTURE_ORIGINS__ !== 'undefined' && Array.isArray(__CAPTURE_ORIGINS__) ? __CAPTURE_ORIGINS__ : ['https://chatgpt.com']);
const CAPTURE_TTL_MS = 120_000;
const CAPTURE_MAX_BYTES = 32_768;

export type ErrorCode =
  | 'NO_USER_ACTION' | 'TAB_UNAVAILABLE' | 'TAB_NOT_ACTIVE' | 'ORIGIN_NOT_ALLOWED' | 'CAPTURE_NOT_PERMITTED' | 'EMPTY_SELECTION'
  | 'SELECTION_TOO_LARGE' | 'EDITABLE_SELECTION' | 'AMBIGUOUS_SELECTION' | 'HIDDEN_SELECTION' | 'NOT_TOP_FRAME' | 'NO_CAPTURE'
  | 'CAPTURE_EXPIRED' | 'TAB_CHANGED' | 'DOCUMENT_CHANGED' | 'SELECTION_CHANGED' | 'ALREADY_DISPATCHED'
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
  | { type: 'CAPTURE'; tabId: number; userActivation: boolean }
  | { type: 'GET_CAPTURE' }
  | { type: 'DISPATCH'; captureId: string; projectId: string; pluginId: string; operationId: string }
  | { type: 'GET_STATUS'; runId: string }
  | { type: 'APPROVE'; runId: string; approvalId: string; approvalCode: string }
  | { type: 'CANCEL'; runId: string; reason: string }
  | { type: 'DISCONNECT' };

export type Reply =
  | { ok: true; type: 'PAIRED'; port: number; expiresAt: string }
  | { ok: true; type: 'CAPTURED'; view: CaptureView }
  | { ok: true; type: 'NO_CAPTURE_HELD' }
  | { ok: true; type: 'PREPARED'; runId: string; lifecycleState: string; duplicate: boolean; captureSha256?: string }
  | { ok: true; type: 'CANCEL_ACCEPTED'; runId: string; lifecycleState: string; updatedAt: string }
  | { ok: true; type: 'STATUS'; runId: string; lifecycleState: string; updatedAt: string }
  | { ok: true; type: 'DECISION'; runId: string; lifecycleState: string; updatedAt: string; duplicate: boolean }
  | { ok: true; type: 'DISCONNECTED' }
  | { ok: false; code: ErrorCode };

const EXPECTED_KEYS: Readonly<Record<PanelMessage['type'], readonly string[]>> = {
  PAIR: ['challengeId', 'code', 'port', 'type'],
  PREPARE: ['operationId', 'pluginId', 'projectId', 'prompt', 'type'],
  CAPTURE: ['tabId', 'type', 'userActivation'],
  GET_CAPTURE: ['type'],
  DISPATCH: ['captureId', 'operationId', 'pluginId', 'projectId', 'type'],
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
    case 'CAPTURE': {
      const { tabId, userActivation } = raw;
      if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0 || tabId > 0x7fffffff || typeof userActivation !== 'boolean') return undefined;
      return { type, tabId, userActivation };
    }
    case 'GET_CAPTURE':
      return { type };
    case 'DISPATCH': {
      const { captureId, projectId, pluginId, operationId } = raw;
      if (!idOk(captureId) || !idOk(projectId) || !idOk(pluginId) || !idOk(operationId)) return undefined;
      return { type, captureId, projectId, pluginId, operationId };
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
  return sendPrepare(m.projectId, m.pluginId, m.operationId, m.prompt);
}

async function sendPrepare(projectId: string, pluginId: string, operationId: string, prompt: string): Promise<Reply> {
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const requestId = `req.${crypto.randomUUID()}`;
  const r = await http(s.endpoint, 'POST', '/v1/runs/prepare', s.bearer, {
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
  if (r.kind === 'failure') return fail(r.code);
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

async function dispatchCapture(m: Extract<PanelMessage, { type: 'DISPATCH' }>): Promise<Reply> {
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
  const reply = await sendPrepare(m.projectId, m.pluginId, m.operationId, snap.text);
  return reply.ok && reply.type === 'PREPARED' ? { ...reply, captureSha256: snap.sha256 } : reply;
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
  if (m.type === 'GET_CAPTURE') return getCapture(); // read-only preview of the held snapshot
  // Pairing and decisions are serialised: one in flight at a time, never auto-retried.
  if (busy) return fail('BUSY');
  busy = true;
  try {
    if (m.type === 'PAIR') return await pair(m);
    if (m.type === 'PREPARE') return await prepare(m);
    if (m.type === 'CAPTURE') return await capture(m);
    if (m.type === 'DISPATCH') return await dispatchCapture(m);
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
