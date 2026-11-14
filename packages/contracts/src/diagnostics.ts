/**
 * SW-062: the ONE diagnostics vocabulary shared by the side panel, the service worker, the daemon HTTP transport and the operator console.
 *
 * - Structured event shape and levels.
 * - Correlation id format + header name (one id follows a request from the panel through the worker into the daemon and back).
 * - A single redaction/sanitising function. Everything that is written to a log, returned to the panel or exported goes through it.
 * - The user-facing error guide: for every code, what it means and what to do next. The code itself is never replaced by a generic one.
 *
 * Pure functions only: no I/O, no Node or Chrome API besides the platform `crypto.getRandomValues`.
 */

export const DIAG_LEVELS = ['DEBUG', 'INFO', 'WARN', 'ERROR'] as const;
export type DiagLevel = (typeof DIAG_LEVELS)[number];
export const DIAG_LEVEL_RANK: Readonly<Record<DiagLevel, number>> = { DEBUG: 10, INFO: 20, WARN: 30, ERROR: 40 };

export const CORRELATION_HEADER = 'x-centcom-correlation-id';
export const CORRELATION_ID_PATTERN = /^corr\.[A-Za-z0-9_-]{8,40}$/;

export type DiagComponent = 'PANEL' | 'WORKER' | 'TRANSPORT' | 'DAEMON' | 'AUTH' | 'OPERATOR' | 'PROVISIONING' | 'RUN' | 'SNAPSHOT' | 'BRIDGE' | 'SETUP';
export type DiagOutcome = 'OK' | 'FAILED' | 'DENIED' | 'REFUSED' | 'STARTED';
export type DiagMetaValue = string | number | boolean | null;

export interface DiagEventV1 {
  readonly ts: string;
  readonly level: DiagLevel;
  readonly component: DiagComponent;
  readonly operation: string;
  /** Stable machine-readable event or error code, e.g. PAIRING_DENIED. */
  readonly event: string;
  readonly correlationId?: string;
  readonly outcome?: DiagOutcome;
  readonly elapsedMs?: number;
  readonly meta?: Readonly<Record<string, DiagMetaValue>>;
}

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function newCorrelationId(): string {
  const bytes = new Uint8Array(12);
  (globalThis as unknown as { crypto: { getRandomValues(a: Uint8Array): Uint8Array } }).crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) { // 12 bytes -> 16 base64url characters, no padding, no btoa dependency
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63] + B64URL[n & 63];
  }
  return `corr.${out}`;
}

/** Returns the id when it is a well-formed correlation id, otherwise undefined (a foreign or hostile value is never trusted or logged). */
export const validCorrelationId = (v: unknown): string | undefined => (typeof v === 'string' && CORRELATION_ID_PATTERN.test(v) ? v : undefined);

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

/** Keys whose VALUE is never recorded, whatever it looks like (secrets, challenge/approval codes, conversation or prompt content, credentials). */
const SENSITIVE_KEY = /^(code|pairingcode|approvalcode|approval_code|bearer|bearertoken|token|accesstoken|secret|password|passwd|authorization|cookie|credential|credentials|prompt|text|body|content|message|selection|reason_text|apikey|api_key|key)$/i;
const SAFE_ID_WORD = /^(corr|run|req|chal|prin|grant|cap|ret|idem|appr|project|plugin|op)[.:][A-Za-z0-9._-]{1,128}$/;
const HEX_DIGEST = /^[a-f0-9]{64}$/;
const LONG_TOKEN = /[A-Za-z0-9_-]{24,}/;
const WIN_PATH = /[A-Za-z]:[\\/][^\s"'<>|]*/g;
const UNC_OR_POSIX_HOME = /(?:\\\\[^\s\\]+\\[^\s"'<>|]*|\/(?:home|Users|root|tmp|var|etc)\/[^\s"'<>|]*)/g;
const BEARER_VALUE = /\bBearer\s+\S+/gi;
export const META_MAX_KEYS = 16;
export const META_MAX_STRING = 200;
export const REDACTED = '[REDACTED]';

/** Scrubs one free-text value: bearer strings, long secret-looking tokens, filesystem paths. Bounded in length. */
export function redactText(input: string): string {
  let s = input.replace(BEARER_VALUE, `Bearer ${REDACTED}`).replace(WIN_PATH, '<path>').replace(UNC_OR_POSIX_HOME, '<path>');
  s = s.split(/(\s+)/).map((w) => (/^\s+$/.test(w) || SAFE_ID_WORD.test(w) || HEX_DIGEST.test(w) || !LONG_TOKEN.test(w) ? w : REDACTED)).join('');
  return s.length > META_MAX_STRING ? `${s.slice(0, META_MAX_STRING)}…` : s;
}

/** Reduces arbitrary metadata to a small flat record of primitives with secrets, content and paths removed. Never throws. */
export function redactMeta(meta: unknown): Record<string, DiagMetaValue> {
  const out: Record<string, DiagMetaValue> = {};
  if (typeof meta !== 'object' || meta === null || Array.isArray(meta)) return out;
  let n = 0;
  for (const [k, v] of Object.entries(meta as Record<string, unknown>)) {
    if (n >= META_MAX_KEYS) { out._truncated = true; break; }
    const key = k.slice(0, 48);
    if (SENSITIVE_KEY.test(key)) { out[key] = REDACTED; n += 1; continue; }
    if (typeof v === 'string') out[key] = redactText(v);
    else if (typeof v === 'number') out[key] = Number.isFinite(v) ? v : null;
    else if (typeof v === 'boolean' || v === null) out[key] = v;
    else if (v === undefined) continue;
    else if (Array.isArray(v)) out[key] = redactText(v.filter((x) => typeof x === 'string' || typeof x === 'number').slice(0, 8).join(','));
    else out[key] = '[OBJECT]';
    n += 1;
  }
  return out;
}

/** Builds a sanitised event. The component, operation and event are constrained to short code-like strings. */
export function makeDiagEvent(e: Omit<DiagEventV1, 'ts' | 'meta'> & { ts?: string; meta?: unknown }): DiagEventV1 {
  const code = (s: string): string => String(s).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 64);
  const route = (s: string): string => String(s).replace(/[^A-Za-z0-9_.:/ -]/g, '_').slice(0, 64); // an operation may be "POST /v1/runs/:runId/status"
  const meta = e.meta === undefined ? undefined : redactMeta(e.meta);
  return {
    ts: e.ts ?? new Date().toISOString(),
    level: e.level,
    component: e.component,
    operation: route(e.operation),
    event: code(e.event),
    ...(validCorrelationId(e.correlationId) ? { correlationId: e.correlationId } : {}),
    ...(e.outcome ? { outcome: e.outcome } : {}),
    ...(typeof e.elapsedMs === 'number' && Number.isFinite(e.elapsedMs) ? { elapsedMs: Math.max(0, Math.round(e.elapsedMs)) } : {}),
    ...(meta && Object.keys(meta).length > 0 ? { meta } : {}),
  };
}

// ---------------------------------------------------------------------------
// Field-level validation detail (safe: field names and a fixed reason vocabulary only, never a received value)
// ---------------------------------------------------------------------------

export const FIELD_REASONS = ['MISSING', 'EMPTY', 'WRONG_TYPE', 'BAD_FORMAT', 'OUT_OF_RANGE', 'TOO_LONG', 'TOO_SHORT', 'UNEXPECTED_FIELD', 'NOT_ALLOWED'] as const;
export type FieldReason = (typeof FIELD_REASONS)[number];
export interface FieldIssue { readonly field: string; readonly reason: FieldReason }

const FIELD_NAME = /^[A-Za-z0-9_.[\]]{1,64}$/;
export const sanitizeFieldIssues = (v: unknown): FieldIssue[] => {
  if (!Array.isArray(v)) return [];
  const out: FieldIssue[] = [];
  for (const x of v.slice(0, 8)) {
    const f = (x as { field?: unknown } | null)?.field;
    const r = (x as { reason?: unknown } | null)?.reason;
    if (typeof f === 'string' && FIELD_NAME.test(f) && typeof r === 'string' && (FIELD_REASONS as readonly string[]).includes(r)) out.push({ field: f, reason: r as FieldReason });
  }
  return out;
};

// ---------------------------------------------------------------------------
// The user-facing error guide
// ---------------------------------------------------------------------------

export interface ErrorGuideEntry { readonly component: DiagComponent; readonly message: string; readonly action: string }

const G = (component: DiagComponent, message: string, action: string): ErrorGuideEntry => ({ component, message, action });

/** Keyed by the stable code. Messages are fixed text (never daemon- or page-supplied). The code is always shown with them. */
export const ERROR_GUIDE: Readonly<Record<string, ErrorGuideEntry>> = {
  INVALID_FIELD: G('WORKER', 'A field in the request is missing or malformed (see the named fields).', 'Correct the named field(s) and retry. Copy only the bare value, not a label such as "code=" or "challenge-id=".'),
  INVALID_REQUEST: G('WORKER', 'The side panel sent a request the service worker does not recognise.', 'Reload the extension and the side panel. If it persists, export diagnostics and report the correlation id.'),
  SENDER_DENIED: G('WORKER', 'The service worker refused the caller: only the extension side panel may drive it.', 'Open the panel from the toolbar icon; do not use a copy of the page.'),
  NOT_PAIRED: G('WORKER', 'The extension has no active pairing with the daemon (never paired, expired, or the service worker restarted and lost it).', 'Issue a fresh pair code in the daemon operator console (pair <extension-id>) and pair again.'),
  BUSY: G('WORKER', 'Another action is still running in the service worker.', 'Wait for it to finish, then retry once.'),
  DAEMON_UNREACHABLE: G('TRANSPORT', 'The extension could not connect to the daemon at the entered port.', 'Check the daemon is running and that the port equals the one it printed ("listening at http://127.0.0.1:<port>").'),
  DAEMON_TIMEOUT: G('TRANSPORT', 'The daemon did not answer in time.', 'Check the daemon process is responsive, then retry.'),
  UNEXPECTED_RESPONSE: G('TRANSPORT', 'The endpoint answered, but not with a my-centcom daemon response.', 'Confirm the port belongs to the my-centcom daemon (not another local program) and that the extension and daemon are the same version.'),
  VALIDATION_FAILED: G('DAEMON', 'The daemon rejected the request fields (see the named fields).', 'Correct the named field(s) and retry; if none are named, export diagnostics.'),
  PAYLOAD_TOO_LARGE: G('DAEMON', 'The request is larger than the daemon accepts.', 'Shorten the text and retry.'),
  UNAUTHENTICATED: G('AUTH', 'The daemon no longer accepts this extension session (token expired, revoked, or the daemon was reset).', 'Pair again with a fresh code.'),
  ORIGIN_DENIED: G('AUTH', 'The daemon does not recognise this extension identity for the request.', 'Make sure the daemon was paired from this same extension (the extension id in "pair <id>" must match chrome://extensions).'),
  PAIRING_DENIED: G('AUTH', 'The daemon did not accept this pairing attempt. The code may be expired, already used, mistyped, or issued for another extension.', 'Issue a new code in the operator console for THIS extension id and pair within its lifetime. (The daemon deliberately does not say which.)'),
  GRANT_DENIED: G('AUTH', 'This pairing has no current grant for that project/plugin/operation.', 'In the operator console run: grant <principal-id> <plugin> <operation>.'),
  DENIED: G('AUTH', 'The daemon denied the request.', 'Check the operator console for the matching correlation id.'),
  APPROVAL_DENIED: G('AUTH', 'The approval id/code was not accepted (wrong, expired or already used).', 'Issue a new approval in the operator console (approve <run-id>) and enter it exactly.'),
  NOT_FOUND: G('DAEMON', 'The daemon does not know that run (or it belongs to another pairing).', 'Check the run id; re-run Prepare if needed.'),
  STATE_CONFLICT: G('RUN', 'The run is not in a state that allows this action.', 'Check run status first.'),
  REGISTRATION_REFUSED: G('DAEMON', 'The installed-tool registration cannot accept this change.', 'Refresh Connected Tools and check identity and qualification. Execution requires B3 qualification; revoked registrations cannot be reviewed again.'),
  CAPABILITY_UNAVAILABLE: G('DAEMON', 'This capability is unavailable in the current installation.', 'Refresh Connected Tools. Install the validated build through the existing update lifecycle if needed.'),
  RETURN_NOT_AVAILABLE: G('SNAPSHOT', 'That run has no final result to return yet.', 'Wait until the run is COMPLETED, then prepare the return.'),
  RETURN_CONFLICT: G('SNAPSHOT', 'A different return snapshot already exists for that run.', 'Use the existing snapshot; do not re-prepare.'),
  SERVER_ERROR: G('DAEMON', 'The daemon failed internally while handling the request.', 'Look up the correlation id in the daemon log (see Diagnostics) and report it.'),
  INTERNAL_ERROR: G('WORKER', 'An unexpected internal failure occurred (not a validation or permission problem).', 'Export diagnostics and report the correlation id.'),
  WORKER_UNAVAILABLE: G('PANEL', 'The side panel could not reach the extension service worker.', 'Reload the extension in chrome://extensions and reopen the panel.'),
  NO_USER_ACTION: G('WORKER', 'The action needs a real click in the panel.', 'Click the button yourself.'),
  TAB_UNAVAILABLE: G('WORKER', 'The target browser tab no longer exists.', 'Switch to the conversation tab and retry.'),
  TAB_NOT_ACTIVE: G('WORKER', 'The target tab is not the active tab.', 'Bring the conversation tab to the front and retry.'),
  TAB_ACCESS_NOT_GRANTED: G('WORKER', 'Chrome has not given the extension access to this tab (no activeTab grant, or the tab is on a site the extension may not read).', 'Open the https://chatgpt.com conversation tab, close the panel, then click the my-centcom toolbar icon while that tab is active.'),
  ORIGIN_NOT_ALLOWED: G('WORKER', 'The active tab is not on the allowed site.', 'Open the https://chatgpt.com conversation tab and retry.'),
  CAPTURE_NOT_PERMITTED: G('WORKER', 'Chrome refused script access to the page, or the page answered unexpectedly.', 'Click the toolbar icon on the conversation tab to re-grant access, then retry.'),
  EMPTY_SELECTION: G('SNAPSHOT', 'Nothing is selected on the page.', 'Select the message text and click the toolbar icon again, or copy the message with ChatGPT\'s Copy button and use "Paste copied text" in this panel.'),
  AMBIGUOUS_SELECTION: G('SNAPSHOT', 'The selection spans several separate ranges.', 'Select one continuous passage.'),
  EDITABLE_SELECTION: G('SNAPSHOT', 'The selection is inside an editable field.', 'Select text from a rendered message instead.'),
  HIDDEN_SELECTION: G('SNAPSHOT', 'The selection is hidden.', 'Select visible text.'),
  NOT_TOP_FRAME: G('SNAPSHOT', 'The selection is inside an embedded frame.', 'Select text in the main conversation.'),
  SELECTION_TOO_LARGE: G('SNAPSHOT', 'The selection exceeds the size limit.', 'Select a shorter passage.'),
  NO_CAPTURE: G('SNAPSHOT', 'There is no captured selection to dispatch.', 'Capture again.'),
  CAPTURE_EXPIRED: G('SNAPSHOT', 'The captured selection expired.', 'Capture again.'),
  TAB_CHANGED: G('SNAPSHOT', 'The tab or page changed since the capture.', 'Capture again on the current page.'),
  DOCUMENT_CHANGED: G('SNAPSHOT', 'The page document changed since the capture.', 'Capture again.'),
  SELECTION_CHANGED: G('SNAPSHOT', 'The selection changed since the capture.', 'Re-select and capture again.'),
  ALREADY_DISPATCHED: G('SNAPSHOT', 'That capture was already sent.', 'Capture again for a new request.'),
  NO_ORIGIN_BINDING: G('SNAPSHOT', 'The worker does not remember which tab this run came from (it restarted, or the run began elsewhere).', 'Return the result manually; the panel will not insert it into an unknown tab.'),
  NO_RETURN: G('SNAPSHOT', 'There is no prepared return to insert.', 'Prepare the return first.'),
  RETURN_EXPIRED: G('SNAPSHOT', 'The prepared return expired.', 'Prepare the return again.'),
  ALREADY_INSERTED: G('SNAPSHOT', 'That return was already inserted.', 'Nothing to do.'),
  RETURN_CHANGED: G('SNAPSHOT', 'The returned text no longer matches what was previewed.', 'Prepare the return again.'),
  INSERT_NOT_PERMITTED: G('SNAPSHOT', 'Chrome refused script access to the originating tab.', 'Click the toolbar icon on that tab to re-grant access, then retry.'),
  COMPOSER_UNAVAILABLE: G('SNAPSHOT', 'The message box was not found on the page.', 'Open the original conversation and retry, or click Copy Result and paste it yourself (Ctrl+V).'),
  COMPOSER_AMBIGUOUS: G('SNAPSHOT', 'More than one message box matched, so the extension did not guess which one to write to.', 'Close extra editors (for example an open message edit) and retry, or click Copy Result and paste it yourself.'),
  COMPOSER_UNSUPPORTED: G('SNAPSHOT', 'The message box is of a type the extension cannot safely write to.', 'Click Copy Result, then paste it into the message box yourself (Ctrl+V). Nothing was sent.'),
  COMPOSER_NOT_EMPTY: G('SNAPSHOT', 'The message box already contains text; nothing was overwritten.', 'Clear the message box and retry, or click Copy Result and paste it where you want it.'),
  READBACK_MISMATCH: G('SNAPSHOT', 'The page did not keep the inserted text exactly, so the extension did not claim it was inserted (see Detail for whether the message box was restored).', 'Click Copy Result, then paste it into the message box yourself (Ctrl+V). The result is kept; nothing was sent and the operation is not run again.'),
  INSERT_FAILED: G('SNAPSHOT', 'Inserting into the message box failed.', 'Click Copy Result, then paste it into the message box yourself (Ctrl+V). Nothing was sent.'),
  // SW-065 explicit clipboard input/output. The extension never reads the clipboard by itself: input is only what the user pastes into the panel.
  PASTE_EMPTY: G('PANEL', 'The paste contained no text.', 'Copy the message with ChatGPT\'s Copy button, click into the paste box and press Ctrl+V.'),
  PASTE_NO_PLAIN_TEXT: G('PANEL', 'The paste contained no plain text (only another format such as HTML or an image), so nothing was used.', 'Copy the message with ChatGPT\'s Copy button (it provides plain text), then paste again.'),
  PASTE_TOO_LARGE: G('PANEL', 'The pasted text exceeds the size limit.', 'Copy a shorter passage and paste again.'),
  CLIPBOARD_WRITE_DENIED: G('PANEL', 'The browser refused to write to the clipboard (permission denied, or the panel did not have focus). Nothing was copied.', 'Click into the panel and click Copy Result again, or select the result text above and press Ctrl+C.'),
  CLIPBOARD_UNAVAILABLE: G('PANEL', 'This browser offers no clipboard writing to the panel. Nothing was copied.', 'Select the result text above and press Ctrl+C.'),
  MALFORMED_REQUEST: G('DAEMON', 'The daemon could not parse the request body.', 'Reload the extension; if it persists export diagnostics.'),
  // SW-062 integrated automation: one actionable message per connection failure (never a raw id dump).
  NATIVE_HOST_MISSING: G('BRIDGE', 'my-centcom is not installed for this browser profile (the local connection helper is not registered).', 'Run the one-time setup (npm run centcom -- install ...), then click Repair connection.'),
  NATIVE_HOST_FORBIDDEN: G('BRIDGE', 'The local connection helper is registered for a different extension identity.', 'Re-run setup so the helper and this extension are installed together (npm run centcom -- install ...).'),
  NATIVE_HOST_FAILED: G('BRIDGE', 'The local connection helper could not be started or answered unexpectedly.', 'Click Repair connection; if it persists run npm run centcom -- selftest and report its correlation id.'),
  HOST_ORIGIN_MISMATCH: G('BRIDGE', 'The local connection helper refused this extension identity.', 'Re-run setup for this extension (npm run centcom -- install ...).'),
  HOST_NOT_INSTALLED: G('BRIDGE', 'The local connection helper has no installation record.', 'Run the one-time setup (npm run centcom -- install ...).'),
  HOST_CONFIG_INVALID: G('BRIDGE', 'The local installation record is unreadable.', 'Re-run setup (npm run centcom -- update).'),
  HOST_CONFIG_TAMPERED: G('BRIDGE', 'The local installation record failed its integrity check, so nothing was started.', 'Re-run setup (npm run centcom -- update) and review what changed.'),
  INSTALL_INTEGRITY_FAILED: G('BRIDGE', 'The installed daemon files differ from the pinned installation, so nothing was started.', 'If you updated my-centcom on purpose, run npm run centcom -- update to re-pin it; otherwise investigate before continuing.'),
  UPDATE_REQUIRES_RECONSENT: G('BRIDGE', 'my-centcom was updated; the new version must be confirmed once before it runs.', 'Run npm run centcom -- update (your existing grants are kept, never widened).'),
  INSTALLATION_REVOKED: G('BRIDGE', 'This installation was revoked.', 'Run the setup again if you want to use my-centcom on this profile.'),
  DAEMON_START_FAILED: G('BRIDGE', 'The local daemon could not be started.', 'Run npm run centcom -- selftest; it names the failing stage.'),
  DAEMON_NOT_RESPONDING: G('BRIDGE', 'The local daemon did not answer.', 'Click Repair connection; if it persists run npm run centcom -- selftest.'),
  SESSION_REFUSED: G('BRIDGE', 'The daemon refused to open a session for this installation.', 'Run npm run centcom -- selftest; re-run setup if the installation was revoked.'),
  HOST_MESSAGE_INVALID: G('BRIDGE', 'The local connection helper rejected the request format.', 'Reload the extension; the extension and helper must be the same version.'),
  HOST_MESSAGE_TOO_LARGE: G('BRIDGE', 'The local connection helper rejected an oversized request.', 'Reload the extension.'),
  HOST_CONFIG_UNAVAILABLE: G('BRIDGE', 'The local installation record could not be read.', 'Re-run setup (npm run centcom -- update).'),
  HOST_INTERNAL_ERROR: G('BRIDGE', 'The local connection helper failed internally.', 'Run npm run centcom -- selftest and report its correlation id.'),
  CAPTURE_NOT_FOUND: G('SNAPSHOT', 'The captured selection is no longer held by the daemon (expired or replaced).', 'Select the text again and click the toolbar icon.'),
  CAPTURE_CONFLICT: G('SNAPSHOT', 'That capture was already used for a different operation.', 'Select the text again and click the toolbar icon for a new run.'),
  RETURN_STALE: G('SNAPSHOT', 'The original conversation tab or page changed, so the result was not inserted there.', 'Open the conversation where you want the draft, click the toolbar icon there, then choose "Use this tab" (the run is not repeated).'),
  RUN_NOT_RUNNABLE: G('RUN', 'This run cannot be started from here (it ended, or its state is uncertain).', 'Review the status shown; an UNKNOWN run is never started again automatically.'),
  RISK_APPROVAL_REQUIRED: G('RUN', 'This operation needs a separate local confirmation before it runs.', 'Confirm it on this computer: npm run centcom -- confirm'),
  OPERATION_NOT_SELECTED: G('PANEL', 'No approved operation is selected.', 'Choose one of the approved operations, then click Run.'),
};

const FALLBACK_GUIDE: ErrorGuideEntry = G('WORKER', 'The operation failed with a code this panel does not know.', 'Export diagnostics and report the code and correlation id.');

export interface FailureDetailV1 {
  readonly operation: string;
  readonly code: string;
  readonly component: DiagComponent;
  readonly message: string;
  readonly action: string;
  readonly correlationId?: string;
  readonly fields?: readonly FieldIssue[];
  readonly httpStatus?: number;
  /** A short FIXED-vocabulary hint (never user data), e.g. WORKER_RESTARTED_SINCE_LAST_PAIRING. */
  readonly note?: string;
}

export const COMPONENT_LABEL: Readonly<Record<DiagComponent, string>> = {
  PANEL: 'side panel', WORKER: 'extension service worker', TRANSPORT: 'browser-to-daemon connection', DAEMON: 'daemon',
  AUTH: 'daemon authorization', OPERATOR: 'operator console', PROVISIONING: 'plugin provisioning', RUN: 'daemon run lifecycle', SNAPSHOT: 'snapshot / composer workflow',
  BRIDGE: 'local connection helper', SETUP: 'setup / self-test',
};

/** Human operation names for each panel message type. */
export const OPERATION_LABELS: Readonly<Record<string, string>> = {
  PAIR: 'Pairing with the daemon', PREPARE: 'Preparing a run', CAPTURE: 'Capturing the selection', GET_CAPTURE: 'Reading the captured selection', DISPATCH: 'Sending the captured selection',
  PREPARE_RETURN: 'Preparing the result for return', GET_RETURN: 'Reading the prepared result', INSERT_RETURN: 'Inserting the result into the composer',
  GET_STATUS: 'Reading run status', APPROVE: 'Approving the run', CANCEL: 'Cancelling the run', DISCONNECT: 'Disconnecting', GET_DIAGNOSTICS: 'Reading diagnostics',
  GET_WORKFLOW: 'Reading the current workflow', RUN: 'Running the selected operation', REBIND_RETURN: 'Using this tab for the result', SET_DEFAULT: 'Saving the default operation',
  REPAIR: 'Repairing the connection', DISMISS: 'Starting over', CONNECT: 'Connecting to the local daemon',
  COPY_RETURN: 'Copying the result to the clipboard', CAPTURE_PASTED: 'Using the pasted text',
};

/** Longest fixed-vocabulary note kept on a failure. A longer or non-conforming note is dropped, so producers order the most important token first. */
export const FAILURE_NOTE_MAX = 200;

export function formatDiagEvent(e: DiagEventV1): string {
  const meta = e.meta ? ` ${Object.entries(e.meta).map(([k, v]) => `${k}=${String(v)}`).join(' ')}` : '';
  return `${e.ts} ${e.level} ${e.component}/${e.operation} ${e.event}${e.outcome ? ` outcome=${e.outcome}` : ''}${typeof e.elapsedMs === 'number' ? ` ms=${e.elapsedMs}` : ''}${e.correlationId ? ` corr=${e.correlationId}` : ''}${meta}`;
}

export function describeFailure(input: { operation: string; code: string; correlationId?: string; fields?: readonly FieldIssue[]; httpStatus?: number; component?: DiagComponent; note?: string }): FailureDetailV1 {
  const g = ERROR_GUIDE[input.code] ?? FALLBACK_GUIDE;
  const fields = input.fields && input.fields.length > 0 ? input.fields : undefined;
  return {
    operation: input.operation,
    code: input.code,
    component: input.component ?? g.component,
    message: g.message,
    action: g.action,
    ...(input.correlationId ? { correlationId: input.correlationId } : {}),
    ...(fields ? { fields } : {}),
    ...(typeof input.httpStatus === 'number' ? { httpStatus: input.httpStatus } : {}),
    ...(input.note && input.note.length <= FAILURE_NOTE_MAX && /^[A-Z0-9_=:. -]+$/.test(input.note) ? { note: input.note } : {}),
  };
}

/** The first line is always `FAILED <CODE>` (stable for tooling); the following lines say what, who, why, next, and the correlation id. */
export function formatFailure(d: FailureDetailV1): string {
  const lines = [`FAILED ${d.code}`, `${d.operation} failed (reported by: ${COMPONENT_LABEL[d.component] ?? d.component}${typeof d.httpStatus === 'number' ? `, HTTP ${d.httpStatus}` : ''}).`, d.message];
  if (d.fields && d.fields.length > 0) lines.push(`Fields: ${d.fields.map((f) => `${f.field} (${f.reason})`).join(', ')}`);
  if (d.note) lines.push(`Detail: ${d.note}`);
  lines.push(`Next: ${d.action}`);
  if (d.correlationId) lines.push(`Correlation id: ${d.correlationId}`);
  return lines.join('\n');
}

/** SW-097-R1: process facts are not workflow success or event categories. Only trusted C06 host lifecycle records count. */
export function describeObservedProcess(events: readonly {component:string;kind:string;summary:string;status:string}[], workflowState?:string): {text:string;evidence:string} {
  const facts=events.filter(e=>e.component==='C06' && e.kind==='LIFECYCLE');
  const settled=[...facts].reverse().find(e=>/^HOST_SETTLED\b/.test(e.summary));
  const exited=[...facts].reverse().find(e=>/^PROCESS_EXITED\b/.test(e.summary));
  const field=(text:string,key:string)=>new RegExp('(?:^|\\s)'+key+'=([A-Za-z0-9_-]+)').exec(text)?.[1];
  const event=settled ?? exited, evidence=event?.status ?? 'UNKNOWN';
  if(event){
    const outcome=settled ? field(settled.summary,'outcome') : 'EXITED';
    const raw=field(event.summary,settled?'exitCode':'code'),exit=raw && /^-?\d+$/.test(raw) && Number.isSafeInteger(Number(raw)) ? Number(raw):null;
    const rawSignal=field(event.summary,'signal'),signal=rawSignal && /^(SIG[A-Z0-9]+|[0-9]+)$/.test(rawSignal)?rawSignal:null;
    const detail=exit!==null ? ` - exit code ${exit}` : signal ? ` - signal ${signal}` : '';
    if(outcome==='TIMEOUT')return{text:'Timed out'+detail,evidence};
    if(outcome==='CANCELLED')return{text:'Cancelled'+detail,evidence};
    if(outcome==='EXITED')return{text:(exit===0?'Completed':exit!==null?'Failed':signal?'Terminated':'Exited - code unavailable')+detail,evidence};
    if(['SPAWN_FAILED','OUTPUT_LIMIT_EXCEEDED','SUPERVISION_FAILED'].includes(outcome??''))return{text:({SPAWN_FAILED:'Launch failed',OUTPUT_LIMIT_EXCEEDED:'Output limit exceeded',SUPERVISION_FAILED:'Supervision failed'} as Record<string,string>)[outcome!]+detail,evidence};
  }
  const launchFailure=[...facts].reverse().find(e=>/^FAILED_NOT_LAUNCHED\b/.test(e.summary));
  if(launchFailure)return{text:'Launch failed - process not started',evidence:launchFailure.status};
  if(['COMPLETED','FAILED','CANCELLED','UNKNOWN'].includes(workflowState??''))return{text:'Unknown - no observed process outcome',evidence:'UNKNOWN'};
  if(workflowState==='CANCEL_REQUESTED')return{text:'Cancellation requested - process outcome pending',evidence:'UNKNOWN'};
  const started=[...facts].reverse().find(e=>/^PROCESS_(SPAWNED|STARTED)\b/.test(e.summary));
  if(started)return{text:'Running - process observed',evidence:started.status};
  return{text:'Not started - no observed process',evidence:workflowState?'UNKNOWN':'OBSERVED'};
}
