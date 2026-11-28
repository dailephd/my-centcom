import {
  CommandCenterRequestSchema,type CommandCenterRequest,
  InstalledCliReviewRequestSchema, type InstalledCliReviewRequest,
  ActivityResponseSchema, WorkflowWatchResponseSchema, describeObservedProcess, type ActivityResponse,
  PairCompleteResponseV1Schema,
  TrustedCliConsentRequestSchema,
  ReviewedPatchRequestV1Schema,
  ReviewedCommitRequestSchema,
  PrepareIntentResponseV1Schema,
  RunStatusResponseV1Schema,
  RunDecisionResponseV1Schema,
  RunCancelAcceptedResponseV1Schema,
  PROMPT_MAX_UTF8_BYTES_STDIN_V1,
  ReturnSnapshotResponseV1Schema,
  ReturnCargoV1Schema,
  ComposerInsertionV1Schema,
  SCHEMA_VERSION_V1,
  NATIVE_HOST_NAME,
  NATIVE_HOST_ERROR_CODES,
  NativeResponseV1Schema,
  CaptureStoreResponseV1Schema,
  CaptureRunResponseV1Schema,
  WorkflowCurrentResponseV1Schema,
  type WorkflowCurrentResponseV1,
  type CaptureFidelity,
  type TabBindingV1,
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
  | 'REGISTRATION_REFUSED' | 'CAPABILITY_UNAVAILABLE' | 'APPROVAL_DENIED' | 'DENIED' | 'NOT_FOUND' | 'STATE_CONFLICT' | 'PAYLOAD_TOO_LARGE' | 'SERVER_ERROR'
  // SW-062
  | 'NATIVE_HOST_MISSING' | 'NATIVE_HOST_FORBIDDEN' | 'NATIVE_HOST_FAILED' | (typeof NATIVE_HOST_ERROR_CODES)[number]
  | 'CAPTURE_NOT_FOUND' | 'CAPTURE_CONFLICT' | 'RETURN_STALE' | 'OPERATION_NOT_SELECTED';

/** Daemon error codes the panel may be told about; anything else is collapsed to a status-derived code. */
const FORWARDED_CODES: ReadonlySet<string> = new Set([
  'VALIDATION_FAILED', 'UNAUTHENTICATED', 'ORIGIN_DENIED', 'PAIRING_DENIED', 'GRANT_DENIED',
  'REGISTRATION_REFUSED', 'CAPABILITY_UNAVAILABLE', 'APPROVAL_DENIED', 'NOT_FOUND', 'STATE_CONFLICT', 'PAYLOAD_TOO_LARGE', 'RETURN_NOT_AVAILABLE', 'RETURN_CONFLICT',
  // SW-062 workflow refusals (fixed codes; never daemon text)
  'CAPTURE_NOT_FOUND', 'CAPTURE_EXPIRED', 'CAPTURE_CONFLICT', 'RETURN_CHANGED', 'ALREADY_INSERTED',
]);

export type PanelMessage =
  | { type: 'SET_TASK'; captureId: string; text: string; sha256: string; userActivation: boolean }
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
  | { type: 'GET_DIAGNOSTICS' }
  // SW-062 one-click workflow (the daemon holds the state; these carry ids, a tab id and a user-action flag only, never text)
  | {type:'COMMAND_CENTER';request:CommandCenterRequest;userActivation:boolean}
  | {type:'TRUSTED_CLI_REVIEW';review:InstalledCliReviewRequest;userActivation:boolean}
  | { type: 'CONNECTED_TOOLS'; action:'discover'|'list'|'review'|'disable'|'revoke'|'enable'; toolId?:string; userActivation:boolean }
  | { type: 'GET_WORKFLOW'; sinceVersion: number; waitMs: number }
  | { type: 'RUN'; captureId: string; projectId: string; pluginId: string; operationId: string; userActivation: boolean }
  | { type: 'RUN_TRUSTED_CODING'; captureId: string; projectId: string; pluginId: string; operationId: string; userActivation: boolean }
  | { type: 'TRUSTED_CONSENT'; projectId: string; pluginId: string; operationId: string; action: 'status' | 'accept' | 'revoke'; challenge?: string; warningVersion?: 'trusted-cli-proposal-v1'; userActivation: boolean }
  | { type: 'RUN_CODING'; captureId: string; projectId: string; pluginId: string; operationId: string; userActivation: boolean }
  | { type: 'CODING_STATUS'; runId: string }
  | { type: 'REVIEWED_COMMIT'; runId: string; proposalId: string; message: string; challenge: string; review: boolean; userActivation: boolean }
  | { type: 'CODING_ACTION'; runId: string; proposalId: string; digest: string; action: 'apply' | 'reject' | 'test' | 'git' | 'commit' | 'finalize' | 'proposal'; userActivation: boolean }
  | { type: 'REVIEWED_PATCH'; runId: string; proposalId: string; digest: string; projectId: string; baseHead: string; challenge: string; action: 'apply' | 'cancel'; userActivation: boolean }
  | { type: 'REBIND_RETURN'; returnId: string; tabId: number; userActivation: boolean }
  | { type: 'SET_DEFAULT'; projectId: string; pluginId: string; operationId: string }
  | { type: 'DISMISS'; captureId: string }
  | { type: 'REPAIR' }
  // SW-065 explicit clipboard paths. The worker itself never touches the clipboard: CAPTURE_PASTED carries text the USER pasted into the panel
  // (normalized to LF there), COPY_RETURN only hands the panel the digest-verified immutable result; the panel writes it on the user's click.
  | { type: 'CAPTURE_PASTED'; tabId: number; text: string; lineEndingsNormalized: number; userActivation: boolean }
  | { type: 'COPY_RETURN'; returnId: string; userActivation: boolean };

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
  | { ok: true; type: 'WORKFLOW'; view: WorkflowView }
  | {ok:true;type:'COMMAND_CENTER';data:unknown}
  | {ok:true;type:'TRUSTED_CLI_REVIEW';data:unknown}
  | { ok:true; type:'CONNECTED_TOOLS'; data:unknown }
  | { ok: true; type: 'CODING'; data: unknown }
  | { ok: true; type: 'RUN_STARTED'; runId: string; lifecycleState: string; consent: string; duplicate: boolean }
  | { ok: true; type: 'REBOUND'; returnId: string }
  | { ok: true; type: 'DEFAULT_SAVED' }
  | { ok: true; type: 'DISMISSED' }
  /** SW-065: the exact immutable result, re-fetched and digest-checked just now. Nothing was inserted or sent; the panel decides nothing about it. */
  | { ok: true; type: 'RETURN_TEXT'; returnId: string; runId: string; text: string; sha256: string; bytes: number }
  | { ok: false; code: ErrorCode; diag?: FailureDetailV1; _x?: FailExtra };

const EXPECTED_KEYS: Readonly<Record<PanelMessage['type'], readonly string[]>> = {
  SET_TASK: ['captureId', 'sha256', 'text', 'type', 'userActivation'],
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
  COMMAND_CENTER:['type','request','userActivation'],
  TRUSTED_CLI_REVIEW:['type','review','userActivation'],
  CONNECTED_TOOLS: ['type','action','toolId','userActivation'],
  GET_WORKFLOW: ['sinceVersion', 'type', 'waitMs'],
  RUN: ['captureId', 'operationId', 'pluginId', 'projectId', 'type', 'userActivation'],
  TRUSTED_CONSENT: ['action', 'challenge', 'operationId', 'pluginId', 'projectId', 'type', 'userActivation', 'warningVersion'],
  RUN_TRUSTED_CODING: ['captureId', 'operationId', 'pluginId', 'projectId', 'type', 'userActivation'],
  RUN_CODING: ['captureId', 'operationId', 'pluginId', 'projectId', 'type', 'userActivation'],
  CODING_STATUS: ['runId', 'type'],
  REVIEWED_COMMIT: ['challenge','message','proposalId','review','runId','type','userActivation'],
  CODING_ACTION: ['action', 'digest', 'proposalId', 'runId', 'type', 'userActivation'],
  REVIEWED_PATCH: ['action', 'baseHead', 'challenge', 'digest', 'projectId', 'proposalId', 'runId', 'type', 'userActivation'],
  REBIND_RETURN: ['returnId', 'tabId', 'type', 'userActivation'],
  SET_DEFAULT: ['operationId', 'pluginId', 'projectId', 'type'],
  DISMISS: ['captureId', 'type'],
  REPAIR: ['type'],
  CAPTURE_PASTED: ['lineEndingsNormalized', 'tabId', 'text', 'type', 'userActivation'],
  COPY_RETURN: ['returnId', 'type', 'userActivation'],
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
  /** SW-062: MANUAL = the diagnostic pair-code path; NATIVE = silently established through the registered native bootstrap host (re-established on loss). */
  readonly source: 'MANUAL' | 'NATIVE';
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
  for (const k of expected) {
    const optional = (type === 'TRUSTED_CONSENT' && (k === 'challenge' || k === 'warningVersion')) ||
      (type === 'CONNECTED_TOOLS' && k === 'toolId' && (raw.action === 'list' || raw.action === 'discover'));
    if (!optional && !Object.prototype.hasOwnProperty.call(raw, k)) add(k, 'MISSING');
  }
  for (const k of Object.keys(raw)) if (!expected.includes(k)) add(k, 'UNEXPECTED_FIELD');
  const bad = (): ParseOutcome => ({ code: 'INVALID_FIELD', fields: sanitizeFieldIssues(issues) });
  if (issues.length > 0) return bad();

  const idIssue = (v: unknown) => strIssue(v, ID_PATTERN);
  const secretIssue = (v: unknown) => strIssue(v, SECRET_PATTERN);
  const boolIssue = (v: unknown): FieldReason | undefined => (typeof v === 'boolean' ? undefined : 'WRONG_TYPE');

  switch (type) {
    case 'SET_TASK': {
      add('captureId', strIssue(raw.captureId, /^cap\.[a-f0-9]{32}$/));
      add('sha256', strIssue(raw.sha256, /^[a-f0-9]{64}$/));
      add('userActivation', boolIssue(raw.userActivation));
      if (typeof raw.text !== 'string') add('text', 'WRONG_TYPE');
      else if (!raw.text.trim()) add('text', 'EMPTY');
      else if (new TextEncoder().encode(raw.text).length > CAPTURE_MAX_BYTES) add('text', 'TOO_LONG');
      else if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(raw.text)) add('text', 'BAD_FORMAT');
      return issues.length ? bad() : { m: { type, captureId: raw.captureId as string, sha256: raw.sha256 as string, text: raw.text as string, userActivation: raw.userActivation as boolean } };
    }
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
    case 'COMMAND_CENTER': {const r=CommandCenterRequestSchema.safeParse(raw.request);if(!r.success||typeof raw.userActivation!=='boolean')return bad();return {m:{type,request:r.data,userActivation:raw.userActivation}};}
    case 'TRUSTED_CLI_REVIEW': {
      const r=InstalledCliReviewRequestSchema.safeParse(raw.review);if(!r.success||typeof raw.userActivation!=='boolean')return bad();return {m:{type,review:r.data,userActivation:raw.userActivation}};
    }
    case 'CONNECTED_TOOLS': {
      if (raw.toolId === undefined && raw.action !== 'list' && raw.action !== 'discover') { add('toolId', 'MISSING'); return bad(); }
      if(!['discover','list','review','disable','revoke','enable'].includes(String(raw.action)) || typeof raw.userActivation!=='boolean' || (raw.toolId!==undefined && (typeof raw.toolId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(raw.toolId))))return bad();
      return {m:{type,action:raw.action as 'discover'|'list'|'review'|'disable'|'revoke'|'enable',toolId:raw.toolId as string|undefined,userActivation:raw.userActivation}};
    }
    case 'GET_WORKFLOW': {
      const { sinceVersion, waitMs } = raw;
      add('sinceVersion', typeof sinceVersion !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(sinceVersion) || sinceVersion < -1 || sinceVersion > 0x7fffffff ? 'OUT_OF_RANGE' : undefined);
      add('waitMs', typeof waitMs !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(waitMs) || waitMs < 0 || waitMs > 25_000 ? 'OUT_OF_RANGE' : undefined);
      return issues.length > 0 ? bad() : { m: { type, sinceVersion: sinceVersion as number, waitMs: waitMs as number } };
    }
    case 'CODING_STATUS': {
      add('runId', strIssue(raw.runId, /^run\.[a-f0-9]{32}$/));
      return issues.length ? bad() : { m: { type, runId: raw.runId as string } };
    }
    case 'REVIEWED_COMMIT': {
      const p=ReviewedCommitRequestSchema.safeParse({schemaVersion:1,proposalId:raw.proposalId,message:raw.message,challenge:raw.challenge});
      add('runId',strIssue(raw.runId,/^run\.[a-f0-9]{32}$/));add('review',boolIssue(raw.review));add('userActivation',boolIssue(raw.userActivation));
      if(!p.success||issues.length)return bad();return{m:{type,runId:raw.runId as string,proposalId:p.data.proposalId,message:p.data.message,challenge:p.data.challenge,review:raw.review as boolean,userActivation:raw.userActivation as boolean}};
    }
    case 'CODING_ACTION': {
      add('runId', strIssue(raw.runId, /^run\.[a-f0-9]{32}$/));
      add('proposalId', strIssue(raw.proposalId, /^prop\.[A-Za-z0-9_-]{16,64}$/));
      add('digest', strIssue(raw.digest, /^[a-f0-9]{64}$/));
      add('action', strIssue(raw.action, /^(apply|reject|test|git|commit|finalize|proposal)$/));
      add('userActivation', boolIssue(raw.userActivation));
      return issues.length ? bad() : { m: { type, runId: raw.runId as string, proposalId: raw.proposalId as string, digest: raw.digest as string, action: raw.action as 'apply' | 'reject' | 'test' | 'git' | 'commit' | 'finalize' | 'proposal', userActivation: raw.userActivation as boolean } };
    }
    case 'TRUSTED_CONSENT': {
      const { type: ignored, userActivation, ...body } = raw;
      const parsed = TrustedCliConsentRequestSchema.safeParse({ schemaVersion: 1, ...body });
      add('userActivation', boolIssue(userActivation));
      if (!parsed.success || issues.length) return bad();
      const { schemaVersion: ignoredVersion, ...values } = parsed.data;
      return { m: { type, ...values, userActivation: userActivation as boolean } };
    }
    case 'REVIEWED_PATCH': {
      const { type: ignored, runId, userActivation, ...body } = raw;
      const parsed = ReviewedPatchRequestV1Schema.safeParse({ schemaVersion: 1, ...body });
      add('runId', strIssue(runId, /^run\.[a-f0-9]{32}$/)); add('userActivation', boolIssue(userActivation));
      if (!parsed.success || issues.length) return bad();
      const { schemaVersion: ignoredVersion, ...values } = parsed.data;
      return { m: { type, runId: runId as string, userActivation: userActivation as boolean, ...values } };
    }
    case 'RUN_TRUSTED_CODING':
    case 'RUN_CODING':
    case 'RUN': {
      const { captureId, projectId, pluginId, operationId, userActivation } = raw;
      add('captureId', typeof captureId !== 'string' ? 'WRONG_TYPE' : !/^cap\.[a-f0-9]{32}$/.test(captureId) ? 'BAD_FORMAT' : undefined);
      add('projectId', idIssue(projectId)); add('pluginId', idIssue(pluginId)); add('operationId', idIssue(operationId)); add('userActivation', boolIssue(userActivation));
      return issues.length > 0 ? bad() : { m: { type, captureId: captureId as string, projectId: projectId as string, pluginId: pluginId as string, operationId: operationId as string, userActivation: userActivation as boolean } };
    }
    case 'REBIND_RETURN': {
      const { returnId, tabId, userActivation } = raw;
      add('returnId', typeof returnId !== 'string' ? 'WRONG_TYPE' : !/^ret\.[a-f0-9]{32}$/.test(returnId) ? 'BAD_FORMAT' : undefined);
      add('tabId', typeof tabId !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(tabId) || tabId < 0 || tabId > 0x7fffffff ? 'OUT_OF_RANGE' : undefined);
      add('userActivation', boolIssue(userActivation));
      return issues.length > 0 ? bad() : { m: { type, returnId: returnId as string, tabId: tabId as number, userActivation: userActivation as boolean } };
    }
    case 'SET_DEFAULT': {
      const { projectId, pluginId, operationId } = raw;
      add('projectId', idIssue(projectId)); add('pluginId', idIssue(pluginId)); add('operationId', idIssue(operationId));
      return issues.length > 0 ? bad() : { m: { type, projectId: projectId as string, pluginId: pluginId as string, operationId: operationId as string } };
    }
    case 'DISMISS': {
      add('captureId', typeof raw.captureId !== 'string' ? 'WRONG_TYPE' : !/^cap\.[a-f0-9]{32}$/.test(raw.captureId) ? 'BAD_FORMAT' : undefined);
      return issues.length > 0 ? bad() : { m: { type, captureId: raw.captureId as string } };
    }
    case 'REPAIR':
      return { m: { type } };
    case 'CAPTURE_PASTED': {
      const { tabId, text, userActivation, lineEndingsNormalized } = raw;
      add('tabId', typeof tabId !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(tabId) || tabId < 0 || tabId > 0x7fffffff ? 'OUT_OF_RANGE' : undefined);
      // SW-066: the panel's count of CRLF/CR breaks it turned into LF (recorded with the capture; the only text change on this path).
      add('lineEndingsNormalized', typeof lineEndingsNormalized !== 'number' ? 'WRONG_TYPE' : !Number.isInteger(lineEndingsNormalized) || lineEndingsNormalized < 0 || lineEndingsNormalized > CAPTURE_MAX_BYTES ? 'OUT_OF_RANGE' : undefined);
      // Exact user text: only emptiness, well-formedness, the canonical LF line break (the panel normalizes; a CR here is refused, never guessed) and size.
      if (typeof text !== 'string') add('text', 'WRONG_TYPE');
      else if (text.trim().length === 0) add('text', 'EMPTY');
      else if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(text) || text.includes('\r')) add('text', 'BAD_FORMAT');
      else if (new TextEncoder().encode(text).length > CAPTURE_MAX_BYTES) add('text', 'TOO_LONG');
      add('userActivation', boolIssue(userActivation));
      return issues.length > 0 ? bad() : { m: { type, tabId: tabId as number, text: text as string, lineEndingsNormalized: lineEndingsNormalized as number, userActivation: userActivation as boolean } };
    }
    case 'COPY_RETURN': {
      const { returnId, userActivation } = raw;
      add('returnId', typeof returnId !== 'string' ? 'WRONG_TYPE' : !/^ret\.[a-f0-9]{32}$/.test(returnId) ? 'BAD_FORMAT' : undefined);
      add('userActivation', boolIssue(userActivation));
      return issues.length > 0 ? bad() : { m: { type, returnId: returnId as string, userActivation: userActivation as boolean } };
    }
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
      signal: path === '/v1/workflow/current' && isPlainObject(body) && body.watchOnly === true ? AbortSignal.timeout(30_000) : AbortSignal.timeout(FETCH_TIMEOUT_MS),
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

// ---------------------------------------------------------------------------
// SW-062 silent session (re-)establishment through the registered native bootstrap host. No code, challenge or port is ever typed: the host (pinned to THIS
// extension id by Chrome's allowed_origins and by its own pinned config) returns a short-lived bearer for the installation's stable principal. The bearer
// lives in worker memory only (no extension storage area is used); a stopped worker simply asks again. The manual PAIR path remains for diagnosis.
// ---------------------------------------------------------------------------

const NATIVE_TIMEOUT_MS = 45_000;
let nativeInFlight: Promise<Session | Reply> | undefined;
let lastConnectFailure: Reply | undefined;

const nativeApiAvailable = (): boolean => typeof (chrome.runtime as unknown as { sendNativeMessage?: unknown }).sendNativeMessage === 'function';

function sendNative(message: unknown): Promise<{ response?: unknown; error?: string }> {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve({ error: 'TIMEOUT' }), NATIVE_TIMEOUT_MS);
    try {
      chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, message as object, (response: unknown) => {
        clearTimeout(t);
        const le = chrome.runtime.lastError;
        resolve(le ? { error: String(le.message ?? 'native error') } : { response });
      });
    } catch {
      clearTimeout(t);
      resolve({ error: 'THROWN' });
    }
  });
}

async function nativeConnect(corr: string): Promise<Session | Reply> {
  const t0 = Date.now();
  const r = await sendNative({ v: 1, type: 'CONNECT' });
  const failed = (code: ErrorCode, note: string): Reply => {
    wlog('WARN', 'BRIDGE', 'CONNECT', code, { correlationId: corr, outcome: 'FAILED', elapsedMs: Date.now() - t0, meta: { note } });
    return fail(code, { component: 'BRIDGE', note });
  };
  if (r.error !== undefined) {
    // Chrome's fixed wording: "Specified native messaging host not found." / "Access to the specified native messaging host is forbidden."
    if (/not found/i.test(r.error)) return failed('NATIVE_HOST_MISSING', 'HOST_NOT_REGISTERED');
    if (/forbidden/i.test(r.error)) return failed('NATIVE_HOST_FORBIDDEN', 'EXTENSION_ID_NOT_ALLOWED');
    return failed('NATIVE_HOST_FAILED', r.error === 'TIMEOUT' ? 'HOST_TIMEOUT' : 'HOST_EXITED');
  }
  const p = NativeResponseV1Schema.safeParse(r.response);
  if (!p.success) return failed('NATIVE_HOST_FAILED', 'HOST_REPLY_INVALID');
  if (!p.data.ok) return failed(p.data.code, 'HOST_REFUSED');
  if (p.data.type !== 'CONNECTED') return failed('NATIVE_HOST_FAILED', 'HOST_REPLY_INVALID');
  const expiresAtMs = Date.parse(p.data.expiresAt);
  if (!(expiresAtMs > Date.now())) return failed('NATIVE_HOST_FAILED', 'SESSION_ALREADY_EXPIRED');
  const s: Session = { endpoint: `http://127.0.0.1:${p.data.port}`, port: p.data.port, bearer: p.data.bearerToken, expiresAtMs, source: 'NATIVE' };
  wlog('INFO', 'BRIDGE', 'CONNECT', 'SESSION_ESTABLISHED', { correlationId: corr, outcome: 'OK', elapsedMs: Date.now() - t0, meta: { port: s.port, daemonStarted: p.data.daemonStarted } });
  return s;
}

/**
 * The session to use: the current one, or (when the native API exists and the user did not choose manual pairing) a fresh one from the native host.
 * Concurrent callers share one in-flight attempt. Without the native API the B02 behaviour is unchanged (NOT_PAIRED).
 */
async function sessionFor(corr: string): Promise<Session | Reply> {
  const s = authedSession();
  if (s) return s;
  if (!nativeApiAvailable()) return fail('NOT_PAIRED');
  nativeInFlight ??= nativeConnect(corr).finally(() => { nativeInFlight = undefined; });
  const out = await nativeInFlight;
  if ('ok' in out) { lastConnectFailure = out; return out; }
  lastConnectFailure = undefined;
  session = out; everPaired = true; sessionEnd = undefined;
  return out;
}

/** An authenticated workflow call; a rejected NATIVE bearer is dropped and re-established once (every workflow route is idempotent). */
async function wcall(corr: string, path: string, body: unknown): Promise<{ status: number; json: unknown } | Reply> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const s = await sessionFor(corr);
    if ('ok' in s) return s;
    const r = await http(corr, s.endpoint, 'POST', path, s.bearer, body);
    if (r.kind === 'failure') {
      // A dead/reused endpoint can accept a socket without replying. Only the
      // read-only snapshot may recover from that ambiguous timeout; mutations
      // must retain their original outcome and must never be replayed here.
      const snapshotTimeout = r.code === 'DAEMON_TIMEOUT' && path === '/v1/workflow/current' && isPlainObject(body) && body.watchOnly !== true;
      if (s.source === 'NATIVE' && (r.code === 'DAEMON_UNREACHABLE' || snapshotTimeout) && attempt === 0 && session === s) { session = undefined; continue; } // daemon restarted on a new port
      return fail(r.code, r.extra);
    }
    if (r.status === 401 && s.source === 'NATIVE' && attempt === 0) { if (session === s) session = undefined; continue; }
    return { status: r.status, json: r.json };
  }
  return fail('UNAUTHENTICATED');
}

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
  session = { endpoint, port: m.port, bearer: parsed.data.bearerToken, expiresAtMs, source: 'MANUAL' };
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
  /**
   * What the bytes ARE. CAPTURED_RENDERED_TEXT: the rendered text of the user's DOM selection (NOT the original Markdown source).
   * PASTED_PLAIN_TEXT (SW-065): the text/plain flavor the user pasted into the panel, LF line breaks; Markdown when copied with ChatGPT's Copy button (unverified).
   */
  readonly fidelity: CaptureFidelity;
  /** SW-066: CRLF/CR line breaks turned into LF before this text was held (pasted path only; 0 for a rendered selection, which is never rewritten). */
  readonly lineEndingsNormalized: number;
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
  /** SW-062: the daemon's id for this capture once it is stored there (encrypted). */
  remoteId?: string;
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
  return { captureId: s.captureId, text: s.text, sha256: s.sha256, bytes: s.bytes, source: s.source, capturedAt: s.capturedAt, expiresAt: s.expiresAt, state: s.consumed ? 'DISPATCHED' : 'CAPTURED', fidelity: s.fidelity, lineEndingsNormalized: s.lineEndingsNormalized, attestation: s.attestation, warnings: s.warnings };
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
    fidelity: 'CAPTURED_RENDERED_TEXT', lineEndingsNormalized: 0, attestation: 'USER_ATTESTED_ONLY',
    warnings: ['RENDERED_TEXT_NOT_SOURCE_MARKDOWN: code fences or formatting in the original message may not be present in the captured text', 'USER_ATTESTED_ONLY: the page is not verified to be an assistant message'],
    tabId: m.tabId, windowId: t.tab.windowId, documentId: injected.documentId, nonce: r.nonce, expiresAtMs: now + CAPTURE_TTL_MS, consumed: false,
  };
  held = snap;
  return { ok: true, type: 'CAPTURED', view: viewOf(snap) };
}

/**
 * SW-065: text the USER pasted into the side panel (their Ctrl+V; the extension never reads the clipboard itself) becomes a capture bound to the same
 * granted tab/document as a selection capture would be: the toolbar click on that conversation is still what grants access, and the result can later be
 * inserted ONLY there. The page is read for its identity (document id + per-document nonce) only; its selection and text are ignored.
 */
async function capturePasted(m: Extract<PanelMessage, { type: 'CAPTURE_PASTED' }>): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION');
  const t = await targetTab(m.tabId);
  if ('ok' in t) return t;
  const injected = await inject(m.tabId);
  if ('ok' in injected) return injected;
  const r = injected.result;
  if (typeof r.href !== 'string' || typeof r.nonce !== 'string' || r.isTop !== true || r.href !== t.tab.url) return fail('DOCUMENT_CHANGED');
  const bytes = new TextEncoder().encode(m.text);
  const now = Date.now();
  held = {
    captureId: `cap.${crypto.randomUUID()}`, text: m.text, sha256: toHex(await crypto.subtle.digest('SHA-256', bytes)), bytes: bytes.length,
    source: r.href, capturedAt: new Date(now).toISOString(), expiresAt: new Date(now + CAPTURE_TTL_MS).toISOString(), state: 'CAPTURED',
    fidelity: 'PASTED_PLAIN_TEXT', lineEndingsNormalized: m.lineEndingsNormalized, attestation: 'USER_ATTESTED_ONLY',
    warnings: ['PASTED_PLAIN_TEXT: the text/plain content you pasted (line breaks normalized to LF); Markdown if it was copied with the message\'s own Copy button, not verified', 'USER_ATTESTED_ONLY: the text is not verified to come from an assistant message'],
    tabId: m.tabId, windowId: t.tab.windowId, documentId: injected.documentId, nonce: r.nonce, expiresAtMs: now + CAPTURE_TTL_MS, consumed: false,
  };
  wlog('INFO', 'SNAPSHOT', 'CAPTURE_PASTED', 'PASTED_TEXT_HELD', { outcome: 'OK', meta: { bytes: bytes.length } });
  return { ok: true, type: 'CAPTURED', view: viewOf(held) };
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

interface InsertTarget { readonly text: string; readonly binding: { readonly tabId: number; readonly nonce: string; readonly documentId: string } }

/**
 * The ONE page injection that writes a draft (shared by the legacy held-return path and the SW-062 durable path). Validated textarea or the narrowly
 * defined ProseMirror composer only (secureInsert.ts); plain text; composer-only focus, no keys, clipboard or submit; stable exact readback in the bound document.
 */
async function injectInsert(h: InsertTarget): Promise<{ inserted: 'TEXTAREA' | 'CONTENTEDITABLE' | 'PROSEMIRROR' } | Reply> {
  let out: Array<{ result?: unknown; frameId?: number; documentId?: string }>;
  try {
    out = await chrome.scripting.executeScript({ target: { tabId: h.binding.tabId, documentIds: [h.binding.documentId] }, func: insertInPage, args: [h.text, h.binding.nonce], world: 'ISOLATED' }) as typeof out;
  } catch { return fail('INSERT_NOT_PERMITTED'); }
  if (!Array.isArray(out) || out.length !== 1 || out[0].frameId !== 0 || typeof out[0].documentId !== 'string' || !isPlainObject(out[0].result)) return fail('INSERT_FAILED');
  const r = out[0].result as { ok?: unknown; code?: unknown; readback?: unknown; editor?: unknown; restored?: unknown; detail?: unknown; diag?: unknown };
  if (r.ok !== true) {
    // fixed-vocabulary, count-only facts from the page function; anything else is dropped (never page text)
    const parts: string[] = [];
    // SW-065: the restore verdict goes FIRST (it says whether the user's message box needs attention), then the count-only detail, then the diag.
    if (r.restored === true) parts.push('DRAFT_RESTORED'); else if (r.restored === false) parts.push('DRAFT_NOT_RESTORED_CHECK_COMPOSER');
    if (typeof r.detail === 'string' && /^[A-Z_]{1,32}(=\d{1,3})?$/.test(r.detail)) parts.push(r.detail);
    // SW-064: stage, byte lengths, short checksums, first mismatch offset and character CATEGORIES only (uppercase token grammar; never page text)
    if (typeof r.diag === 'string' && /^S=[A-Z]{1,12}( [A-Z]=[A-Z0-9]{1,10}(\.[A-F0-9]{8})?){1,9}$/.test(r.diag)) parts.push(r.diag);
    else if (r.diag !== undefined) parts.push('DIAG_DROPPED_NONCONFORMING'); // never silently lose the fact that the page reported something
    return fail(typeof r.code === 'string' && INSERT_CODES.has(r.code) ? (r.code as ErrorCode) : 'INSERT_FAILED', parts.length ? { component: 'SNAPSHOT', note: parts.join(' ') } : undefined);
  }
  // INSERTED is claimed only after the draft read back byte-for-byte, in the document the run departed from
  if (r.readback !== h.text || out[0].documentId !== h.binding.documentId) return fail('READBACK_MISMATCH');
  if (r.editor !== 'TEXTAREA' && r.editor !== 'CONTENTEDITABLE' && r.editor !== 'PROSEMIRROR') return fail('INSERT_FAILED');
  return { inserted: r.editor };
}

async function insertReturn(m: Extract<PanelMessage, { type: 'INSERT_RETURN' }>, corr: string): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION'); // a contemporaneous deliberate click, as for capture
  const h = heldReturn;
  if ((!h || h.returnId !== m.returnId) && lastWorkflow?.ret?.returnId === m.returnId) return insertDurable(m.returnId, corr); // SW-062 daemon-held return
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
  const ins = await injectInsert(h);
  if (!('inserted' in ins)) return ins;
  h.state = 'INSERTED';
  const r = { editor: ins.inserted };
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

// ---------------------------------------------------------------------------
// SW-062 durable one-click workflow. The daemon's SQLite is authoritative (capture, run, return, receipts); this worker only holds a cache and can be
// stopped at any moment: every entry point re-reads the daemon (resume/reconcile) and never replays a dispatch.
// ---------------------------------------------------------------------------

export interface WorkflowView {
  readonly activity: ActivityResponse | null;
  readonly daemonHealth: {state:string;version:string;observedAt:string|null;activityFreshness:string};
  readonly version: number;
  readonly phase: string;
  readonly connection: 'CONNECTED' | 'MANUAL' | 'REPAIR';
  readonly operations: WorkflowCurrentResponseV1['operations'];
  readonly preferred: WorkflowCurrentResponseV1['preferred'];
  readonly capture: { captureId: string; text: string; sha256: string; bytes: number; source: string; state: string; expiresAt: string; fidelity: CaptureFidelity; lineEndingsNormalized: number; attestation: 'USER_ATTESTED_ONLY' } | null;
  readonly run: { runId: string; lifecycleState: string; consent: string; failure: { category: string; basis: string; causeDetermined: boolean; correlationId: string } | null } | null;
  readonly ret: { returnId: string; text: string; sha256: string; bytes: number; state: string; code: string | null; rebinds: number } | null;
  /** The last failure the user should see (connection, capture or insertion), already correlated and actionable. */
  readonly problem: FailureDetailV1 | null;
}

let wfVersion = 0;
let lastWorkflow: WorkflowCurrentResponseV1 | undefined;
let lastActivity: ActivityResponse | null = null;
let activityConnected = false;
let activityRetryAt=0,activityFailures=0;
const activityUnavailable=():void=>{activityConnected=false;activityRetryAt=Date.now()+Math.min(30_000,1000*2**Math.min(activityFailures++,5));};
let daemonHealthState: 'CONNECTED'|'DISCONNECTED'|'RECONNECTING' = 'DISCONNECTED';
let connectionObservedAt:string|null=null;
let connectionProblem:FailureDetailV1|null=null;
let recoveryFailures=0, nextRecoveryAt=0;
let workflowDirty=true;
let watchInFlight:Promise<void>|undefined;
let reconcileInFlight:Promise<void>|undefined;
const healthy=()=>{connectionProblem=null;daemonHealthState='CONNECTED';connectionObservedAt=new Date().toISOString();recoveryFailures=0;nextRecoveryAt=0;};
const disconnected=()=>{daemonHealthState='DISCONNECTED';activityConnected=false;nextRecoveryAt=Date.now()+Math.min(30_000,1000*2**Math.min(recoveryFailures++,5));};

async function readActivity(runId: string, timeoutMs: number, corr: string): Promise<void> {
  const cursor = lastActivity?.runId === runId ? lastActivity.cursor : '0:0:0';
  const r = await wcall(corr, `${runPath(runId)}/activity`, {schemaVersion:1, cursor, timeoutMs});
  if ('ok' in r || r.status !== 200) { activityUnavailable(); return; }
  const p = ActivityResponseSchema.safeParse(r.json);
  if (!p.success || p.data.runId !== runId || (lastWorkflow?.run && lastWorkflow.run.runId !== runId)) { activityUnavailable(); return; }
  // A delayed older response must never roll a source cursor backwards or resurrect a previous task.
  if (lastActivity?.runId === runId && p.data.cursor.split(':').some((n,i)=>Number(n)<Number(lastActivity!.cursor.split(':')[i]))) return;
  const previous = lastActivity?.runId === runId ? lastActivity.events : [];
  const merged = new Map(previous.map(e => [e.id,e]));
  for (const e of p.data.events) merged.set(e.id,e);
  const events = [...merged.values()].sort((a,b) => a.ts.localeCompare(b.ts) || a.id[0]!.localeCompare(b.id[0]!) || Number(a.id.slice(2))-Number(b.id.slice(2))).slice(-80);
  lastActivity = {...p.data, events}; activityConnected = true; activityFailures=0;activityRetryAt=0;
}
let lastWorkflowKey = '';
let lastProblem: FailureDetailV1 | null = null;
let pendingCapture: Promise<void> | undefined;
const versionWaiters = new Set<() => void>();
const bump = (): void => { workflowDirty=true; notifyVersion(); };
const notifyVersion = (): void => { wfVersion += 1; for (const w of [...versionWaiters]) w(); versionWaiters.clear(); };

const asDiag = (r: Reply, type: string, corr: string): FailureDetailV1 | null => {
  const f = finalize(r, type, corr);
  return !f.ok && f.diag ? f.diag : null;
};

function bindingOf(s: Snapshot): TabBindingV1 {
  return { tabId: s.tabId, windowId: s.windowId, frameId: 0, documentId: s.documentId, nonce: s.nonce, sourceUrl: s.source };
}

/** Stores the worker-held capture in the daemon (encrypted there). Idempotent per selection and document. */
async function persistHeld(corr: string): Promise<Reply | undefined> {
  const snap = held;
  if (!snap || snap.remoteId || snap.expiresAtMs <= Date.now()) return undefined;
  const r = await wcall(corr, '/v1/captures', { schemaVersion: SCHEMA_VERSION_V1, text: snap.text, sha256: snap.sha256, bytes: snap.bytes, fidelity: snap.fidelity, lineEndingsNormalized: snap.lineEndingsNormalized, binding: bindingOf(snap) });
  if ('ok' in r) return r;
  if (r.status !== 201 && r.status !== 200) return errorFrom(r);
  const p = CaptureStoreResponseV1Schema.safeParse(r.json);
  if (!p.success || p.data.sha256 !== snap.sha256) return fail('UNEXPECTED_RESPONSE');
  snap.remoteId = p.data.captureId;
  return undefined;
}

/**
 * Toolbar click on the source tab: the SAME trusted user gesture grants activeTab for that tab and opens the panel. Chrome requires sidePanel.open to be
 * called synchronously inside the gesture, so it is called first; capture runs independently (no ordering between the two is assumed: the panel reads the
 * result through GET_WORKFLOW whenever it arrives).
 */
function toolbarCapture(tabId: number): void {
  const corr = newCorrelationId();
  pendingCapture = (async () => {
    const prev = held;
    const r = await capture({ type: 'CAPTURE', tabId, userActivation: true });
    if (!r.ok) {
      // An empty selection on a tab while a result waits for a target is how the user points at a new tab: keep the workflow, only report the hint.
      if (r.code === 'EMPTY_SELECTION' && prev) held = prev;
      lastProblem = asDiag(r, 'CAPTURE', corr);
      return;
    }
    lastProblem = null;
    const s = await sessionFor(corr); // the toolbar path is the daily path: it connects natively when it can
    if ('ok' in s) { lastProblem = asDiag(s, 'CONNECT', corr); return; }
    const p = await persistHeld(corr);
    if (p) lastProblem = asDiag(p, 'CAPTURE', corr);
  })().catch(() => { lastProblem = asDiag(fail('INTERNAL_ERROR'), 'CAPTURE', corr); }).finally(() => { pendingCapture = undefined; bump(); });
}

const phaseOf = (w: WorkflowCurrentResponseV1 | undefined, connected: boolean): string => {
  if (!connected) return 'REPAIR';
  if (!w) return 'CONNECTING';
  const run = w.run;
  if (!run) return w.capture && w.capture.state === 'CAPTURED' ? 'CAPTURED' : 'NO_CAPTURE';
  switch (run.lifecycleState) {
    case 'AWAITING_USER_APPROVAL': case 'CREATED': return 'AWAITING_RISK_APPROVAL';
    case 'QUEUED': return 'QUEUED';
    case 'STARTING': case 'RUNNING': case 'WAITING_AGENT_APPROVAL': case 'CANCEL_REQUESTED': return 'RUNNING';
    case 'COMPLETED': return w.ret ? w.ret.state : 'COMPLETED';
    default: return run.lifecycleState;
  }
};

async function readCurrent(corr: string): Promise<WorkflowCurrentResponseV1 | Reply> {
  const r = await wcall(corr, '/v1/workflow/current', { schemaVersion: SCHEMA_VERSION_V1 });
  if ('ok' in r) return r;
  if (r.status !== 200) return errorFrom(r);
  const p = WorkflowCurrentResponseV1Schema.safeParse(r.json);
  if(p.success) { healthy(); return p.data; }
  return fail('UNEXPECTED_RESPONSE');
}

/** Reconcile with the daemon; on COMPLETED without a prepared return, prepare the digest-checked preview automatically (insertion stays explicit). */
async function reconcile(corr: string): Promise<{ w?: WorkflowCurrentResponseV1; problem?: Reply }> {
  let w = await readCurrent(corr); // also (re-)establishes the native session when needed
  if (!('ok' in w) && session && held && !held.remoteId && !held.consumed && held.expiresAtMs > Date.now()) {
    // a capture the user took (toolbar or Capture button) that is not yet durable is stored now that a connection exists
    const held0 = await persistHeld(corr);
    lastProblem = held0 && !held0.ok ? asDiag(held0, 'CAPTURE', corr) : lastProblem;
    const again = await readCurrent(corr);
    if (!('ok' in again)) w = again;
  }
  if ('ok' in w) return { problem: w };
  if (w.run && w.run.lifecycleState === 'COMPLETED' && !w.ret) {
    const s = authedSession();
    if (s) {
      const f = await fetchReturn(s, w.run.runId, corr);
      if ('ok' in f) lastProblem = asDiag(f, 'PREPARE_RETURN', corr);
      const again = await readCurrent(corr);
      if (!('ok' in again)) w = again;
    }
  }
  return { w };
}

function viewOfWorkflow(w: WorkflowCurrentResponseV1 | undefined, problem: FailureDetailV1 | null, connected: boolean): WorkflowView {
  const localOnly = held && !held.remoteId && held.expiresAtMs > Date.now() ? held : undefined;
  const cap = w?.capture && w.capture.state !== 'EXPIRED'
    ? { captureId: w.capture.captureId, text: w.capture.text, sha256: w.capture.sha256, bytes: w.capture.bytes, source: w.capture.binding.sourceUrl, state: w.capture.state, expiresAt: w.capture.expiresAt, fidelity: w.capture.fidelity, lineEndingsNormalized: w.capture.lineEndingsNormalized, attestation: 'USER_ATTESTED_ONLY' as const }
    : localOnly ? { captureId: '', text: localOnly.text, sha256: localOnly.sha256, bytes: localOnly.bytes, source: localOnly.source, state: 'CAPTURED_NOT_STORED', expiresAt: localOnly.expiresAt, fidelity: localOnly.fidelity, lineEndingsNormalized: localOnly.lineEndingsNormalized, attestation: 'USER_ATTESTED_ONLY' as const } : null;
  return {
    activity: w?.run && lastActivity?.runId === w.run.runId ? lastActivity : null,
    daemonHealth: {state:daemonHealthState,version:w?.daemonVersion ?? 'UNAVAILABLE',observedAt:connectionObservedAt,activityFreshness:activityConnected?'OBSERVED':lastActivity?'STALE':'UNKNOWN'},
    version: wfVersion,
    phase: phaseOf(w, connected),
    connection: !connected ? 'REPAIR' : session?.source === 'MANUAL' ? 'MANUAL' : 'CONNECTED',
    operations: w?.operations ?? [],
    preferred: w?.preferred ?? null,
    capture: cap,
    run: w?.run ? { runId: w.run.runId, lifecycleState: w.run.lifecycleState, consent: w.run.consent, failure: w.run.failure ?? null } : null,
    ret: w?.ret ? { returnId: w.ret.returnId, text: w.ret.text, sha256: w.ret.sha256, bytes: w.ret.bytes, state: w.ret.state, code: w.ret.code, rebinds: w.ret.rebinds } : null,
    problem,
  };
}

/** One shared authenticated conditional wait per worker, including idle/no-run state. Closing the last panel issues no new wait. */
async function watchWorkflow(waitMs:number,corr:string):Promise<void>{
  if(watchInFlight)return watchInFlight;
  const revision=lastWorkflow?.revision;
  if(!revision){workflowDirty=true;return;}
  const task=(async()=>{
    const r=await wcall(corr,'/v1/workflow/current',{schemaVersion:1,watchOnly:true,sinceRevision:revision,timeoutMs:Math.max(0,Math.min(25000,waitMs-250))});
    if('ok' in r || r.status!==200){connectionProblem=asDiag('ok' in r?r:errorFrom(r),'CONNECT',corr);disconnected();return;}
    const p=WorkflowWatchResponseSchema.safeParse(r.json);
    if(!p.success){connectionProblem=asDiag(fail('UNEXPECTED_RESPONSE'),'CONNECT',corr);disconnected();return;}
    healthy();
    if(p.data.revision!==lastWorkflow?.revision)workflowDirty=true;
    else if(!activityConnected && lastWorkflow?.run && Date.now()>=activityRetryAt)await readActivity(lastWorkflow.run.runId,0,corr);
  })();
  watchInFlight=task;
  try{await task;}finally{if(watchInFlight===task)watchInFlight=undefined;}
}
async function refreshWorkflow(corr:string):Promise<void>{
  if(reconcileInFlight)return reconcileInFlight;
  const task=(async()=>{
    const startVersion=wfVersion;
    if(daemonHealthState!=='CONNECTED')daemonHealthState='RECONNECTING';
    const {w,problem}=await reconcile(corr);
    if(problem){connectionProblem=asDiag(problem,'CONNECT',corr);disconnected();return;}
    if(w){lastWorkflow=w;healthy();
      if(w.run)await readActivity(w.run.runId,0,corr);
      else activityConnected=false;
      if(wfVersion===startVersion)workflowDirty=false;
    }
  })();
  reconcileInFlight=task;
  try{await task;}finally{if(reconcileInFlight===task)reconcileInFlight=undefined;}
}
async function getWorkflow(m: Extract<PanelMessage, { type: 'GET_WORKFLOW' }>, corr: string): Promise<Reply> {
  if(pendingCapture)await pendingCapture;
  if(m.waitMs>0 && m.sinceVersion===wfVersion && (!workflowDirty || daemonHealthState!=='CONNECTED')){
    let wake:()=>void=()=>undefined;
    const local=new Promise<void>(r=>{wake=r;versionWaiters.add(r);});
    let timer:ReturnType<typeof setTimeout>|undefined;
    const ms=daemonHealthState==='CONNECTED'?m.waitMs:Math.min(m.waitMs,Math.max(0,nextRecoveryAt-Date.now()));
    const timeout=new Promise<void>(r=>{timer=setTimeout(r,ms);});
    try{await Promise.race([local,timeout,daemonHealthState==='CONNECTED'?watchWorkflow(m.waitMs,corr):new Promise<void>(()=>undefined)]);}
    finally{versionWaiters.delete(wake);if(timer)clearTimeout(timer);}
  }
  const explicit=m.sinceVersion<0;
  if((explicit || workflowDirty || daemonHealthState!=='CONNECTED' || !lastWorkflow) && (explicit || Date.now()>=nextRecoveryAt))await refreshWorkflow(corr);
  const view=viewOfWorkflow(lastWorkflow,daemonHealthState==='CONNECTED'?lastProblem:connectionProblem??lastProblem,daemonHealthState==='CONNECTED');
  // Observation timestamps prove health, but are not task changes and must not trigger redundant snapshot/coding reads.
  const key=JSON.stringify({...view,version:0,problem:view.problem?.code??null,daemonHealth:{...view.daemonHealth,observedAt:null},activity:view.activity?{...view.activity,collectedAt:null}:null});
  if(key!==lastWorkflowKey){lastWorkflowKey=key;notifyVersion();}
  return{ok:true,type:'WORKFLOW',view:{...view,version:wfVersion}};
}

async function codingCall(m: Extract<PanelMessage, { type: 'CODING_STATUS' | 'CODING_ACTION' }>, corr: string): Promise<Reply> {
  if (m.type === 'CODING_ACTION' && !m.userActivation) return fail('NO_USER_ACTION');
  const r = await wcall(corr, `/v1/coding/${encodeURIComponent(m.runId)}/${m.type === 'CODING_STATUS' ? 'status' : 'action'}`,
    m.type === 'CODING_STATUS' ? { schemaVersion: 1 } : { schemaVersion: 1, proposalId: m.proposalId, digest: m.digest, action: m.action });
  if ('ok' in r) return r;
  if (r.status !== 200) return errorFrom(r);
  if (!isPlainObject(r.json) || r.json.schemaVersion !== 1) return fail('UNEXPECTED_RESPONSE');
  return { ok: true, type: 'CODING', data: r.json };
}

async function runSelected(m: Extract<PanelMessage, { type: 'RUN' | 'RUN_CODING' | 'RUN_TRUSTED_CODING' }>, corr: string): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION');
  const cur = await readCurrent(corr);
  if ('ok' in cur) return cur;
  const c = cur.capture;
  if (!c || c.captureId !== m.captureId) return fail('CAPTURE_NOT_FOUND');
  if (c.state === 'EXPIRED') return fail('CAPTURE_EXPIRED');
  if (!cur.operations.some((o) => o.projectId === m.projectId && o.pluginId === m.pluginId && o.operationId === m.operationId)) return fail('OPERATION_NOT_SELECTED');
  if (c.state === 'CAPTURED') {
    // The capture must still come from the same allowlisted tab, window, URL and document (a navigated or replaced page needs a fresh capture).
    const t = await targetTab(c.binding.tabId);
    if ('ok' in t) return !t.ok && t.code === 'TAB_NOT_ACTIVE' ? fail('TAB_CHANGED') : t;
    if (t.tab.windowId !== c.binding.windowId || t.tab.url !== c.binding.sourceUrl) return fail('TAB_CHANGED');
    const now = await inject(c.binding.tabId);
    if ('ok' in now) return now;
    if (now.documentId !== c.binding.documentId || now.result.nonce !== c.binding.nonce) return fail('DOCUMENT_CHANGED');
  }
  // Idempotent at the daemon (keys derived from the capture id): a repeated click or a lost reply can never start a second run.
  const r = await wcall(corr, `/v1/captures/${encodeURIComponent(m.captureId)}/${m.type !== 'RUN' ? 'coding' : 'run'}`, { schemaVersion: SCHEMA_VERSION_V1, projectId: m.projectId, pluginId: m.pluginId, operationId: m.operationId, ...(m.type === 'RUN_TRUSTED_CODING' ? { executionMode: 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY' } : {}) });
  if ('ok' in r) return r;
  if (r.status !== 200 && r.status !== 202) return errorFrom(r);
  const p = CaptureRunResponseV1Schema.safeParse(r.json);
  if (!p.success) return fail('UNEXPECTED_RESPONSE');
  lastProblem = null;
  bump();
  return { ok: true, type: 'RUN_STARTED', runId: p.data.runId, lifecycleState: p.data.lifecycleState, consent: p.data.consent, duplicate: p.data.duplicate };
}

async function recordReceipt(corr: string, returnId: string, sha256: string, state: 'INSERTED_UNSENT' | 'RETURN_STALE' | 'INSERT_FAILED', extra: { code?: string; editor?: string } = {}): Promise<void> {
  await wcall(corr, `/v1/returns/${encodeURIComponent(returnId)}/receipt`, { schemaVersion: SCHEMA_VERSION_V1, state, sha256, ...extra });
}

async function insertDurable(returnId: string, corr: string): Promise<Reply> {
  const cur = await readCurrent(corr);
  if ('ok' in cur) return cur;
  const ret = cur.ret;
  if (!ret || ret.returnId !== returnId) return fail('NO_RETURN');
  if (ret.state === 'INSERTED_UNSENT') return fail('ALREADY_INSERTED');
  const s = authedSession();
  if (!s || !cur.run) return fail('NOT_PAIRED');
  // 1. the daemon must still serve exactly these bytes to this still-granted requester
  const f = await fetchReturn(s, cur.run.runId, corr);
  if ('ok' in f) return f;
  if (f.snap.returnId !== ret.returnId || f.snap.sha256 !== ret.sha256 || f.snap.text !== ret.text) return fail('RETURN_CHANGED');
  // 2. the bound tab, window and URL, still allowlisted and active; a changed target is RETURN_STALE (never auto-rebound)
  const b = ret.binding;
  const t = await targetTab(b.tabId);
  const stale = async (why: string): Promise<Reply> => { await recordReceipt(corr, ret.returnId, ret.sha256, 'RETURN_STALE', { code: why }); bump(); return fail('RETURN_STALE', { component: 'SNAPSHOT', note: why }); };
  if ('ok' in t) return !t.ok && (t.code === 'TAB_NOT_ACTIVE' || t.code === 'TAB_UNAVAILABLE' || t.code === 'ORIGIN_NOT_ALLOWED') ? stale(t.code) : t;
  if (t.tab.windowId !== b.windowId || t.tab.url !== b.sourceUrl) return stale('TAB_CHANGED');
  // 3. write the draft into that document only, read it back exactly; never submit
  const ins = await injectInsert({ text: ret.text, binding: { tabId: b.tabId, nonce: b.nonce, documentId: b.documentId } });
  if (!('inserted' in ins)) {
    if (!ins.ok && ins.code === 'DOCUMENT_CHANGED') return stale('DOCUMENT_CHANGED');
    if (!ins.ok) await recordReceipt(corr, ret.returnId, ret.sha256, 'INSERT_FAILED', { code: ins.code.slice(0, 40) });
    bump();
    return ins;
  }
  await recordReceipt(corr, ret.returnId, ret.sha256, 'INSERTED_UNSENT', { editor: ins.inserted });
  bump();
  return { ok: true, type: 'INSERTED', receipt: { returnId: ret.returnId, runId: cur.run.runId, sha256: ret.sha256, bytes: ret.bytes, insertionMode: 'DOM_TEXTAREA', editor: ins.inserted, readback: 'MATCH', submission: 'NOT_SUBMITTED_BY_EXTENSION' } };
}

/**
 * SW-065 Copy Result. Hands the panel the EXACT immutable result for the user's own clipboard write: the daemon must still serve exactly these bytes to this
 * still-granted requester right now (digest, length and text re-checked), otherwise nothing is released. No tab is touched and no receipt is recorded:
 * copying is not insertion, the return state machine is unchanged, and the user decides where (and whether) to paste. Repeating it is harmless.
 */
async function copyReturn(m: Extract<PanelMessage, { type: 'COPY_RETURN' }>, corr: string): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION');
  const released = (returnId: string, runId: string, snap: ReturnView): Reply => {
    wlog('INFO', 'SNAPSHOT', 'COPY_RETURN', 'RESULT_RELEASED_FOR_COPY', { correlationId: corr, outcome: 'OK', meta: { bytes: snap.bytes } });
    return { ok: true, type: 'RETURN_TEXT', returnId, runId, text: snap.text, sha256: snap.sha256, bytes: snap.bytes };
  };
  const h = heldReturn;
  if (h && h.returnId === m.returnId) { // the legacy (advanced section) held return
    const s = authedSession();
    if (!s) return fail('NOT_PAIRED');
    const f = await fetchReturn(s, h.runId, corr);
    if ('ok' in f) return f;
    if (f.snap.returnId !== h.returnId || f.snap.sha256 !== h.sha256 || f.snap.text !== h.text) return fail('RETURN_CHANGED');
    return released(h.returnId, h.runId, f.snap);
  }
  const cur = await readCurrent(corr);
  if ('ok' in cur) return cur;
  const ret = cur.ret;
  if (!ret || ret.returnId !== m.returnId || !cur.run) return fail('NO_RETURN');
  const s = authedSession();
  if (!s) return fail('NOT_PAIRED');
  const f = await fetchReturn(s, cur.run.runId, corr);
  if ('ok' in f) return f;
  if (f.snap.returnId !== ret.returnId || f.snap.sha256 !== ret.sha256 || f.snap.text !== ret.text) return fail('RETURN_CHANGED');
  return released(ret.returnId, cur.run.runId, f.snap);
}

/** The user's explicit choice to put the SAME finished result into the conversation open in `tabId` (after clicking the toolbar icon there). No re-run. */
async function rebindReturn(m: Extract<PanelMessage, { type: 'REBIND_RETURN' }>, corr: string): Promise<Reply> {
  if (m.userActivation !== true) return fail('NO_USER_ACTION');
  const cur = await readCurrent(corr);
  if ('ok' in cur) return cur;
  const ret = cur.ret;
  if (!ret || ret.returnId !== m.returnId) return fail('NO_RETURN');
  if (ret.state === 'INSERTED_UNSENT') return fail('ALREADY_INSERTED');
  const t = await targetTab(m.tabId);
  if ('ok' in t) return t;
  const doc = await inject(m.tabId); // identity only (document id + per-document nonce); an empty selection is expected here
  if ('ok' in doc) return doc;
  if (typeof doc.result.nonce !== 'string' || doc.result.isTop !== true || doc.result.href !== t.tab.url) return fail('DOCUMENT_CHANGED');
  const r = await wcall(corr, `/v1/returns/${encodeURIComponent(m.returnId)}/rebind`, {
    schemaVersion: SCHEMA_VERSION_V1, sha256: ret.sha256, binding: { tabId: m.tabId, windowId: t.tab.windowId, frameId: 0, documentId: doc.documentId, nonce: doc.result.nonce, sourceUrl: t.tab.url as string },
  });
  if ('ok' in r) return r;
  if (r.status !== 200) return errorFrom(r);
  bump();
  return { ok: true, type: 'REBOUND', returnId: m.returnId };
}

async function setDefault(m: Extract<PanelMessage, { type: 'SET_DEFAULT' }>, corr: string): Promise<Reply> {
  const r = await wcall(corr, '/v1/workflow/preference', { schemaVersion: SCHEMA_VERSION_V1, projectId: m.projectId, pluginId: m.pluginId, operationId: m.operationId });
  if ('ok' in r) return r;
  if (r.status !== 200) return errorFrom(r);
  bump();
  return { ok: true, type: 'DEFAULT_SAVED' };
}

async function dismiss(m: Extract<PanelMessage, { type: 'DISMISS' }>, corr: string): Promise<Reply> {
  if (held?.remoteId === m.captureId) held = undefined;
  const r = await wcall(corr, '/v1/workflow/dismiss', { schemaVersion: SCHEMA_VERSION_V1, captureId: m.captureId });
  if ('ok' in r) return r;
  if (r.status !== 200) return errorFrom(r);
  lastProblem = null;
  bump();
  return { ok: true, type: 'DISMISSED' };
}

async function repair(corr: string): Promise<Reply> {
  if (session?.source === 'NATIVE') session = undefined; // a manual (diagnostic) pairing is never silently replaced
  lastProblem = null; nextRecoveryAt=0; recoveryFailures=0;
  bump();
  return getWorkflow({ type: 'GET_WORKFLOW', sinceVersion: -1, waitMs: 0 }, corr);
}

function diagnosticsExport(): string {
  const currentActivity = lastWorkflow?.run?.runId === lastActivity?.runId ? lastActivity : null;
  let version = 'unknown';
  try { const mf = (chrome.runtime as unknown as { getManifest?: () => { version?: string; version_name?: string } }).getManifest?.(); version = (mf?.version_name ?? mf?.version ?? 'unknown').replace(/\s+/g, '_'); } catch { /* not available */ }
  const head = [
    '# my-centcom extension diagnostics (redacted: no secrets, codes, tokens, prompts, page text or paths)',
    `extensionVersion=${version} workerStartedAt=${workerStartedAt} exportedAt=${new Date().toISOString()}`,
    `paired=${session !== undefined && session.expiresAtMs > Date.now()}${session ? ` port=${session.port} sessionExpiresAt=${new Date(session.expiresAtMs).toISOString()}` : ''} everPairedThisWorkerRun=${everPaired}${sessionEnd ? ` lastSessionEnd=${sessionEnd}` : ''}`,
    `heldCapture=${held !== undefined} heldReturn=${heldReturn !== undefined} knownRunOrigins=${origins.size} events=${diagRing.length}`,
    `daemonVersion=${lastWorkflow?.daemonVersion ?? currentActivity?.daemonVersion ?? 'UNAVAILABLE'} connection=${daemonHealthState} authenticatedObservedAt=${connectionObservedAt ?? 'UNAVAILABLE'} activityFreshness=${activityConnected?'OBSERVED':currentActivity?'STALE':'UNKNOWN'}`,
    `project=${lastWorkflow?.preferred?.projectId ?? 'UNAVAILABLE'} agent=${lastWorkflow?.preferred?.pluginId ?? 'UNAVAILABLE'} operation=${lastWorkflow?.preferred?.operationId ?? 'UNAVAILABLE'}`,
    `run=${lastWorkflow?.run?.runId ?? 'UNAVAILABLE'} phase=${lastWorkflow?.run?.lifecycleState ?? 'UNAVAILABLE'} processStatus=${describeObservedProcess(currentActivity?.events ?? [],lastWorkflow?.run?.lifecycleState).text} processEvidence=${activityConnected?describeObservedProcess(currentActivity?.events ?? [],lastWorkflow?.run?.lifecycleState).evidence:currentActivity?'STALE':'UNKNOWN'} recovery=${lastWorkflow?.run?.lifecycleState === 'UNKNOWN' ? 'UNKNOWN; not restarted' : 'durable cursor replay'}`,
    `failureCategory=${lastWorkflow?.run?.failure?.category ?? 'UNAVAILABLE / no recorded failure'} failureBasis=${lastWorkflow?.run?.failure?.basis ?? 'UNAVAILABLE'} correlation=${lastWorkflow?.run?.failure?.correlationId ?? 'UNAVAILABLE'}`,
    `productionTEST=DISABLED TEST_BOUNDARY_UNVERIFIED; strict OS isolation NOT_VERIFIED; trusted consent is separate`,
    'UNAVAILABLE/REDACTED: credentials, private paths, prompts, model output, file contents, hidden reasoning; stdout/stderr only when sanitized telemetry recorded it.',
  ];
  const activity = currentActivity?.events.map(e => `${e.ts} ${e.severity} ${e.component} ${activityConnected ? e.status : 'STALE'} ${e.runId} ${e.id} ${e.kind}: ${e.summary}`) ?? ['Backend events UNAVAILABLE.'];
  const report = [...head, ...activity, ...diagRing.slice(-40).map(formatDiagEvent)].join('\n');
  return report.length <= 32000 ? report : report.slice(0,31920) + '\nEXPORT_TRUNCATED: diagnostic size limit; older records remain subject to retention.';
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
  const fin = finalize(out, type, corr);
  // SW-065: an Insert Draft failure stays visible in the workflow view (code, Detail and correlation id) until the next successful step, instead of
  // living only in the one reply the panel happened to render before its next refresh.
  if (type === 'INSERT_RETURN' && !(fin.ok === false && fin.code === 'BUSY')) { const before = lastProblem; lastProblem = fin.ok ? null : fin.diag ?? null; if (before !== lastProblem) bump(); }
  return fin;
}

async function route(raw: unknown, sender: chrome.runtime.MessageSender | undefined, corr: string): Promise<Reply> {
  if (!senderAllowed(sender)) return fail('SENDER_DENIED');
  const parsed = parseMessage(raw);
  if (!('m' in parsed)) return fail(parsed.code, { fields: parsed.fields });
  const m = parsed.m;
  if (m.type === 'DISCONNECT') {
    session = undefined;
    sessionEnd = 'DISCONNECTED'; daemonHealthState='DISCONNECTED'; activityConnected=false;
    heldReturn = undefined; origins.clear();
    return { ok: true, type: 'DISCONNECTED' };
  }
  if (m.type === 'GET_DIAGNOSTICS') return { ok: true, type: 'DIAGNOSTICS', text: diagnosticsExport(), count: diagRing.length };
  if (m.type === 'GET_STATUS') return getStatus(m, corr); // read-only; may overlap with other calls
  if (m.type === 'GET_CAPTURE') return getCapture(); // read-only preview of the held snapshot
  if (m.type === 'GET_RETURN') return getReturn(); // read-only preview of the held return snapshot
  if(m.type==='COMMAND_CENTER'){
    if(!['snapshot','status','result','documentation'].includes(m.request.action)&&!m.userActivation)return fail('NO_USER_ACTION');
    const r=await wcall(corr,'/v1/connected-tools/center',m.request);if('ok' in r)return r;if(r.status!==200)return errorFrom(r);return {ok:true,type:'COMMAND_CENTER',data:r.json};
  }
  if(m.type==='TRUSTED_CLI_REVIEW'){
    if(m.review.action!=='list'&&!m.userActivation)return fail('NO_USER_ACTION');
    const r=await wcall(corr,'/v1/connected-tools/trusted',m.review);if('ok' in r)return r;if(r.status!==200)return errorFrom(r);return {ok:true,type:'TRUSTED_CLI_REVIEW',data:r.json};
  }
  if(m.type==='CONNECTED_TOOLS'){
    if(m.action!=='list'&&!m.userActivation)return fail('NO_USER_ACTION');
    const r=await wcall(corr,'/v1/connected-tools',{schemaVersion:1,action:m.action,...(m.toolId?{toolId:m.toolId}:{})});
    if('ok' in r)return r;if(r.status!==200)return errorFrom(r);
    return {ok:true,type:'CONNECTED_TOOLS',data:r.json};
  }
  if (m.type === 'GET_WORKFLOW') return getWorkflow(m, corr); // read-only resume/reconcile; may overlap with other calls
  if (m.type === 'CODING_STATUS') return codingCall(m, corr);
  if (m.type === 'COPY_RETURN') return copyReturn(m, corr); // read-only (idempotent snapshot read); never blocked by an unrelated action in flight
  // Pairing and decisions are serialised: one in flight at a time, never auto-retried.
  if (busy) return fail('BUSY');
  busy = true;
  try {
    if (m.type === 'SET_TASK') {
      if (!m.userActivation) return fail('NO_USER_ACTION');
      const bytes = new TextEncoder().encode(m.text);
      if (toHex(await crypto.subtle.digest('SHA-256', bytes)) !== m.sha256) return fail('READBACK_MISMATCH');
      const cur = await readCurrent(corr); if ('ok' in cur) return cur;
      const c = cur.capture;
      if (!c || c.captureId !== m.captureId || c.state !== 'CAPTURED') return fail('CAPTURE_CONFLICT');
      const t = await targetTab(c.binding.tabId); if ('ok' in t) return t;
      if (t.tab.url !== c.binding.sourceUrl || t.tab.windowId !== c.binding.windowId) return fail('TAB_CHANGED');
      const page = await inject(c.binding.tabId); if ('ok' in page) return page;
      if (page.documentId !== c.binding.documentId || page.result.nonce !== c.binding.nonce) return fail('DOCUMENT_CHANGED');
      if (c.text === m.text && c.sha256 === m.sha256 && c.bytes === bytes.length) return {ok:true,type:'CAPTURED',view: { ...c, state:'CAPTURED', source:c.binding.sourceUrl, capturedAt:c.createdAt, attestation:'USER_ATTESTED_ONLY', warnings:[] }};
      const r = await wcall(corr, '/v1/captures', {schemaVersion:1, text:m.text, sha256:m.sha256, bytes:bytes.length, binding:c.binding, fidelity:'EDITED_TASK_TEXT', lineEndingsNormalized:0, editOf:c.captureId});
      if ('ok' in r) return r;
      const p = CaptureStoreResponseV1Schema.safeParse(r.json);
      if ((r.status !== 200 && r.status !== 201) || !p.success || p.data.sha256 !== m.sha256 || p.data.bytes !== bytes.length) return fail('READBACK_MISMATCH');
      const check = await readCurrent(corr);
      if ('ok' in check || check.capture?.captureId !== p.data.captureId || check.capture.text !== m.text) return fail('READBACK_MISMATCH');
      bump();
      return {ok:true,type:'CAPTURED',view:{...check.capture,state:'CAPTURED',source:c.binding.sourceUrl,capturedAt:p.data.createdAt,attestation:'USER_ATTESTED_ONLY',warnings:[]}};
    }
    if(m.type==='REVIEWED_COMMIT'){
      if(!m.userActivation)return fail('NO_USER_ACTION');
      const r=await wcall(corr,`/v1/coding/${encodeURIComponent(m.runId)}/${m.review?'commit-review':'reviewed-commit'}`,{schemaVersion:1,proposalId:m.proposalId,message:m.message,challenge:m.challenge});
      if('ok'in r)return r;return r.status===200?{ok:true,type:'CODING',data:r.json}:errorFrom(r);
    }
    if (m.type === 'REVIEWED_PATCH') {
      if (!m.userActivation) return fail('NO_USER_ACTION');
      const { type: ignored, runId, userActivation: ignoredActivation, ...body } = m;
      const r = await wcall(corr, `/v1/coding/${encodeURIComponent(runId)}/reviewed-patch`, { schemaVersion: 1, ...body });
      if ('ok' in r) return r;
      return r.status === 200 ? { ok: true, type: 'CODING', data: r.json } : errorFrom(r);
    }
    if (m.type === 'TRUSTED_CONSENT') {
      if (m.action !== 'status' && !m.userActivation) return fail('NO_USER_ACTION');
      const r = await wcall(corr, '/v1/coding/trusted-consent', { schemaVersion: 1, projectId: m.projectId, pluginId: m.pluginId, operationId: m.operationId, action: m.action, ...(m.challenge ? { challenge: m.challenge } : {}), ...(m.warningVersion ? { warningVersion: m.warningVersion } : {}) });
      if ('ok' in r) return r;
      return r.status === 200 ? { ok: true, type: 'CODING', data: r.json } : errorFrom(r);
    }
    if (m.type === 'PAIR') return await pair(m, corr);
    if (m.type === 'PREPARE') return await prepare(m, corr);
    if (m.type === 'CAPTURE') {
      const c = await capture(m);
      // SW-062: with a native session the capture is also stored durably (a manual diagnostic pairing keeps the B04 worker-memory behaviour).
      if (c.ok && session?.source === 'NATIVE') { const p = await persistHeld(corr); lastProblem = p ? asDiag(p, 'CAPTURE', corr) : null; bump(); }
      return c;
    }
    if (m.type === 'CAPTURE_PASTED') {
      const c = await capturePasted(m);
      if (c.ok) { lastProblem = null; if (session?.source === 'NATIVE') { const p = await persistHeld(corr); lastProblem = p ? asDiag(p, 'CAPTURE_PASTED', corr) : null; } bump(); }
      return c;
    }
    if (m.type === 'DISPATCH') return await dispatchCapture(m, corr);
    if (m.type === 'PREPARE_RETURN') return await prepareReturn(m, corr);
    if (m.type === 'INSERT_RETURN') return await insertReturn(m, corr);
    if (m.type === 'RUN' || m.type === 'RUN_CODING' || m.type === 'RUN_TRUSTED_CODING') return await runSelected(m, corr);
    if (m.type === 'CODING_ACTION') return await codingCall(m, corr);
    if (m.type === 'REBIND_RETURN') return await rebindReturn(m, corr);
    if (m.type === 'SET_DEFAULT') return await setDefault(m, corr);
    if (m.type === 'DISMISS') return await dismiss(m, corr);
    if (m.type === 'REPAIR') return await repair(corr);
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
    if (typeof tab?.id !== 'number') return;
    // FIRST and synchronously: Chrome only honours sidePanel.open inside the user gesture. Then (SW-062) capture from the same gesture's activeTab grant.
    void chrome.sidePanel.open({ tabId: tab.id }).catch(() => undefined);
    toolbarCapture(tab.id);
  });
} catch {
  /* sidePanel/action unavailable */
}
