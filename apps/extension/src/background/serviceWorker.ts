import {
  BrowserRequestV1Schema,
  LoopbackHttpRequestV1Schema,
  LoopbackHttpResponseV1Schema,
  ContractErrorV1Schema,
  NormalizedResultSchema,
  NormalizedEventV1Schema,
  RunLifecycleRecordV1Schema,
  createProjectId,
  createPluginId,
  createOperationId,
  createBrowserRequestId,
  createIdempotencyKey,
  BoundedFileResponseV1Schema,
  ArtifactRecordV1Schema,
  ShipmentSelectionV1Schema,
  ReturnCargoV1Schema,
  verifyShipmentProvenance,
  createShipmentId,
  createRunId,
} from '@my-centcom/contracts';

/**
 * Manifest V3 Extension Service Worker for the M03/M04 fixture path.
 * Bridges probe-page user actions -> content script selection -> daemon loopback HTTP.
 *
 * Scope: fixture-only. Nothing here establishes compatibility with the real ChatGPT Web DOM.
 */

const FIXTURE_PROJECT_ID = 'project.m03-fixture';
const FIXTURE_PLUGIN_ID = 'plugin.m03-fake';
const FIXTURE_OPERATION_ID = 'run-sentinel';
const DEFAULT_CONVERSATION_ID = 'conversation.m03-fixture';
const FETCH_TIMEOUT_MS = 15000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_ID_LENGTH = 256;

// In-memory count of in-flight dispatches (diagnostics only).
const activeRequests = new Set<string>();

interface SelectionSnapshot {
  tabId: number;
  sourceUrl: string;
  conversationId: string;
  text: string;
  fingerprint: string;
}

interface Failure {
  success: false;
  errorType: string;
  errorCode?: string;
  statusCode?: number;
  requestId?: string;
  idempotencyKey?: string;
  error: string;
}

function failure(
  errorType: string,
  error: string,
  extra: Partial<Failure> = {}
): Failure {
  return { success: false, errorType, error, ...extra };
}

// ---------------------------------------------------------------------------
// Sender validation
// ---------------------------------------------------------------------------

/**
 * Only the extension-owned probe page may issue preview/dispatch instructions.
 * An absent id/url, a content script (page URL) or another extension page is rejected.
 */
function isProbePageSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }
  if (typeof sender.url !== 'string') {
    return false;
  }
  const probeUrl = chrome.runtime.getURL('probe/index.html');
  if (sender.url !== probeUrl && !sender.url.startsWith(`${probeUrl}?`)) {
    return false;
  }
  return sender.frameId === undefined || sender.frameId === 0;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isProbePageSender(sender)) {
    sendResponse(
      failure(
        'UNAUTHORIZED_SENDER',
        'Message rejected: sender is not the extension probe page'
      )
    );
    return true;
  }

  const action = (message as { action?: unknown } | null)?.action;

  if (action === 'GET_WORKER_INFO') {
    const isServiceWorkerGlobalScope =
      typeof (globalThis as unknown as { ServiceWorkerGlobalScope?: unknown }).ServiceWorkerGlobalScope !== 'undefined';
    sendResponse({
      extensionId: chrome.runtime.id,
      isServiceWorkerGlobalScope,
      hasWindowObject: typeof window === 'undefined',
      activeRequestsCount: activeRequests.size,
    });
    return true;
  }

  if (action === 'PREVIEW_FIXTURE_SELECTION') {
    handlePreview(message as Record<string, unknown>)
      .then((res) => sendResponse(res))
      .catch(() => sendResponse(failure('UNHANDLED_EXCEPTION', 'Preview failed unexpectedly')));
    return true;
  }

  if (action === 'DISPATCH_FIXTURE_PROMPT') {
    handleDispatch(message as Record<string, unknown>)
      .then((res) => sendResponse(res))
      .catch(() => sendResponse(failure('UNHANDLED_EXCEPTION', 'Dispatch failed unexpectedly')));
    return true; // Keep channel open for async response
  }

  if (action === 'FETCH_FIXTURE_EVIDENCE') {
    handleFetchEvidence(message as Record<string, unknown>)
      .then((res) => sendResponse(res))
      .catch(() => sendResponse(failure('UNHANDLED_EXCEPTION', 'Evidence fetch failed unexpectedly')));
    return true;
  }

  if (action === 'PREPARE_FIXTURE_RETURN') {
    handlePrepareReturn(message as Record<string, unknown>)
      .then((res) => sendResponse(res))
      .catch(() => sendResponse(failure('UNHANDLED_EXCEPTION', 'Return preparation failed unexpectedly')));
    return true;
  }

  return false;
});

// ---------------------------------------------------------------------------
// Fixture URL / daemon URL validation
// ---------------------------------------------------------------------------

function isLoopbackFixtureUrl(url: unknown): url is string {
  if (typeof url !== 'string') {
    return false;
  }
  try {
    const parsed = new URL(url);
    return (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') &&
      parsed.username === '' &&
      parsed.password === ''
    );
  } catch {
    return false;
  }
}

/**
 * Accepts only canonical `http://127.0.0.1:<port>` (one optional trailing slash).
 * Rejects other hosts, schemes, credentials, paths, queries, fragments and invalid ports.
 */
function canonicalDaemonUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 64) {
    return undefined;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return undefined;
  }
  if (
    parsed.protocol !== 'http:' ||
    parsed.hostname !== '127.0.0.1' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    parsed.pathname !== '/'
  ) {
    return undefined;
  }
  if (!/^[0-9]{1,5}$/.test(parsed.port)) {
    return undefined;
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return undefined;
  }
  const canonical = `http://127.0.0.1:${port}`;
  if (raw !== canonical && raw !== `${canonical}/`) {
    return undefined;
  }
  return canonical;
}

// ---------------------------------------------------------------------------
// Selection capture and fingerprint
// ---------------------------------------------------------------------------

async function computeSelectionFingerprint(
  tabId: number,
  sourceUrl: string,
  conversationId: string,
  capturedText: string
): Promise<string> {
  const bytes = new TextEncoder().encode(
    JSON.stringify([tabId, sourceUrl, conversationId, capturedText])
  );
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

type TabResolution = { ok: true; tabId: number } | { ok: false; failure: Failure };

async function resolveTargetTab(targetTabId: unknown): Promise<TabResolution> {
  if (targetTabId !== undefined && targetTabId !== null) {
    if (typeof targetTabId !== 'number' || !Number.isInteger(targetTabId) || targetTabId < 0) {
      return {
        ok: false,
        failure: failure('INVALID_TARGET_TAB', 'targetTabId must be a non-negative integer'),
      };
    }
    return { ok: true, tabId: targetTabId };
  }

  const tabs = await chrome.tabs.query({ url: ['http://127.0.0.1/*', 'http://localhost/*'] });
  const candidates = tabs.filter(
    (tab) => typeof tab.id === 'number' && isLoopbackFixtureUrl(tab.url)
  );
  if (candidates.length === 0) {
    return {
      ok: false,
      failure: failure(
        'TARGET_TAB_NOT_FOUND',
        'No loopback fixture tab found with the fixture content script'
      ),
    };
  }
  if (candidates.length > 1) {
    return {
      ok: false,
      failure: failure(
        'AMBIGUOUS_TARGET_TAB',
        `Multiple fixture tabs open (${candidates.length}); an explicit target tab is required`
      ),
    };
  }
  return { ok: true, tabId: candidates[0].id as number };
}

type SnapshotResult = { ok: true; snapshot: SelectionSnapshot } | { ok: false; failure: Failure };

async function readSelection(tabId: number): Promise<SnapshotResult> {
  let tab: chrome.tabs.Tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return {
      ok: false,
      failure: failure('TARGET_TAB_NOT_FOUND', 'Target tab no longer exists'),
    };
  }

  if (!isLoopbackFixtureUrl(tab.url)) {
    return {
      ok: false,
      failure: failure(
        'INVALID_TARGET_TAB',
        'Target tab is not a loopback fixture page'
      ),
    };
  }
  const sourceUrl = tab.url;

  let capture: {
    success?: boolean;
    text?: unknown;
    conversationId?: unknown;
    sourceUrl?: unknown;
    error?: unknown;
  };
  try {
    capture = await chrome.tabs.sendMessage(tabId, { action: 'CAPTURE_SELECTION' });
  } catch {
    return {
      ok: false,
      failure: failure(
        'CONTENT_SCRIPT_COMMUNICATION_ERROR',
        'Failed to communicate with the fixture content script'
      ),
    };
  }

  if (
    !capture ||
    capture.success !== true ||
    typeof capture.text !== 'string' ||
    capture.text.length === 0
  ) {
    return {
      ok: false,
      failure: failure('SELECTION_CAPTURE_FAILED', 'Content script did not return a fixture selection'),
    };
  }
  if (capture.sourceUrl !== sourceUrl) {
    return {
      ok: false,
      failure: failure('SELECTION_CAPTURE_FAILED', 'Content script source does not match the target tab'),
    };
  }

  const conversationId =
    typeof capture.conversationId === 'string' && capture.conversationId.length > 0
      ? capture.conversationId
      : DEFAULT_CONVERSATION_ID;

  const fingerprint = await computeSelectionFingerprint(tabId, sourceUrl, conversationId, capture.text);
  return {
    ok: true,
    snapshot: { tabId, sourceUrl, conversationId, text: capture.text, fingerprint },
  };
}

// ---------------------------------------------------------------------------
// Preview (read-only; never contacts the daemon)
// ---------------------------------------------------------------------------

async function handlePreview(msg: Record<string, unknown>) {
  const target = await resolveTargetTab(msg.targetTabId);
  if (!target.ok) {
    return target.failure;
  }
  const read = await readSelection(target.tabId);
  if (!read.ok) {
    return read.failure;
  }
  return { success: true as const, preview: read.snapshot };
}

// ---------------------------------------------------------------------------
// Response validation
// ---------------------------------------------------------------------------

interface SentRequest {
  requestId: string;
  idempotencyKey: string;
  projectId: string;
}

type ValidatedResponse =
  | { kind: 'success'; runId: string; outputSummary: string; lifecycleState: string }
  | { kind: 'rejected'; errorCode: string }
  | { kind: 'malformed'; reason: string };

function malformed(reason: string): ValidatedResponse {
  return { kind: 'malformed', reason };
}

function validateDaemonResponse(
  httpStatus: number,
  body: unknown,
  sent: SentRequest
): ValidatedResponse {
  const envelope = LoopbackHttpResponseV1Schema.safeParse(body);
  if (!envelope.success) {
    return malformed('ENVELOPE_SCHEMA_INVALID');
  }
  const response = envelope.data;
  if (response.requestId !== sent.requestId) {
    return malformed('REQUEST_ID_MISMATCH');
  }
  if (response.statusCode !== httpStatus) {
    return malformed('STATUS_CODE_MISMATCH');
  }
  const topLevel = body as Record<string, unknown>;

  if (httpStatus >= 400) {
    if (response.data !== undefined) {
      return malformed('ERROR_RESPONSE_CARRIES_DATA');
    }
    const error = ContractErrorV1Schema.safeParse(response.error);
    if (!error.success) {
      return malformed('ERROR_SCHEMA_INVALID');
    }
    if (error.data.correlationId !== sent.requestId) {
      return malformed('ERROR_CORRELATION_MISMATCH');
    }
    if (topLevel.errorCode !== undefined && topLevel.errorCode !== error.data.errorCode) {
      return malformed('ERROR_CODE_CONTRADICTION');
    }
    return { kind: 'rejected', errorCode: error.data.errorCode };
  }

  if (httpStatus !== 200) {
    return malformed('UNEXPECTED_SUCCESS_STATUS');
  }
  if (response.error !== undefined || topLevel.errorCode !== undefined) {
    return malformed('SUCCESS_RESPONSE_CARRIES_ERROR');
  }
  const data = response.data;
  if (!data) {
    return malformed('SUCCESS_DATA_MISSING');
  }

  const runId = data.runId;
  if (typeof runId !== 'string' || runId.length === 0) {
    return malformed('RUN_ID_MISSING');
  }

  const result = NormalizedResultSchema.safeParse(data.result);
  if (!result.success || result.data.runId !== runId) {
    return malformed('RESULT_RUN_ID_MISMATCH');
  }
  if (result.data.exitCode !== 0) {
    return malformed('RESULT_NOT_SUCCESSFUL');
  }

  if (!Array.isArray(data.events)) {
    return malformed('EVENTS_MISSING');
  }
  for (const rawEvent of data.events) {
    const event = NormalizedEventV1Schema.safeParse(rawEvent);
    if (!event.success || event.data.runId !== runId) {
      return malformed('EVENT_RUN_ID_MISMATCH');
    }
  }

  const lifecycle = RunLifecycleRecordV1Schema.safeParse(data.lifecycleRecord);
  if (
    !lifecycle.success ||
    lifecycle.data.runId !== runId ||
    lifecycle.data.projectId !== sent.projectId ||
    lifecycle.data.idempotencyKey !== sent.idempotencyKey
  ) {
    return malformed('LIFECYCLE_RECORD_MISMATCH');
  }
  if (lifecycle.data.currentState !== 'COMPLETED' || data.status !== 'COMPLETED') {
    return malformed('TERMINAL_STATE_MISMATCH');
  }
  if (data.outputSummary !== result.data.outputSummary) {
    return malformed('OUTPUT_SUMMARY_MISMATCH');
  }

  return {
    kind: 'success',
    runId,
    outputSummary: result.data.outputSummary,
    lifecycleState: lifecycle.data.currentState,
  };
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

function optionalId(value: unknown, prefix: string): string | Failure {
  if (value === undefined || value === null || value === '') {
    return `${prefix}${crypto.randomUUID()}`;
  }
  if (typeof value !== 'string' || value.length > MAX_ID_LENGTH) {
    return failure('INVALID_REQUEST_IDENTITY', 'requestId/idempotencyKey must be bounded strings');
  }
  return value;
}

async function handleDispatch(msg: Record<string, unknown>): Promise<object> {
  // 1. The destination is validated before anything is captured or any credential is touched.
  const daemonUrl = canonicalDaemonUrl(msg.daemonUrl);
  if (!daemonUrl) {
    return failure(
      'INVALID_DAEMON_URL',
      'Daemon URL must be canonical http://127.0.0.1:<port>'
    );
  }

  const authToken = typeof msg.token === 'string' ? msg.token : '';
  if (authToken.length === 0) {
    return failure('MISSING_TOKEN', 'No authorization token supplied', {
      errorCode: 'MISSING_OR_INVALID_AUTHORIZATION',
    });
  }

  // 2. A prior explicit preview is mandatory.
  const rawPreview = msg.preview as Partial<SelectionSnapshot> | undefined;
  if (
    !rawPreview ||
    typeof rawPreview.tabId !== 'number' ||
    typeof rawPreview.fingerprint !== 'string' ||
    rawPreview.fingerprint.length === 0
  ) {
    return failure('PREVIEW_REQUIRED', 'Dispatch requires a successful prior preview');
  }

  // 3. Re-read the exact selection; the preview never authorizes changed content.
  const fresh = await readSelection(rawPreview.tabId);
  if (!fresh.ok) {
    return failure('STALE_REQUEST_OR_SELECTION', 'Previewed selection can no longer be read', {
      errorCode: 'STALE_REQUEST_OR_SELECTION',
    });
  }
  if (fresh.snapshot.fingerprint !== rawPreview.fingerprint) {
    return failure(
      'STALE_REQUEST_OR_SELECTION',
      'Selection, source, conversation or tab changed since preview',
      { errorCode: 'STALE_REQUEST_OR_SELECTION' }
    );
  }

  // 4. Build correlated requests.
  const requestIdValue = optionalId(msg.requestId, 'req.m04-');
  if (typeof requestIdValue !== 'string') {
    return requestIdValue;
  }
  const idempotencyValue = optionalId(msg.idempotencyKey, 'idem.m04-');
  if (typeof idempotencyValue !== 'string') {
    return idempotencyValue;
  }

  const browserRequest = BrowserRequestV1Schema.parse({
    schemaVersion: 1,
    requestId: createBrowserRequestId(requestIdValue),
    action: 'DISPATCH_PROMPT',
    projectId: createProjectId(FIXTURE_PROJECT_ID),
    pluginId: createPluginId(FIXTURE_PLUGIN_ID),
    operationId: createOperationId(FIXTURE_OPERATION_ID),
    payload: { prompt: fresh.snapshot.text },
    conversationId: fresh.snapshot.conversationId,
    timestamp: new Date().toISOString(),
  });

  const loopbackRequest = LoopbackHttpRequestV1Schema.parse({
    schemaVersion: 1,
    requestId: browserRequest.requestId,
    authToken,
    action: browserRequest.action,
    projectId: browserRequest.projectId,
    pluginId: browserRequest.pluginId,
    operationId: browserRequest.operationId,
    payload: browserRequest.payload,
    idempotencyKey: createIdempotencyKey(idempotencyValue),
  });
  const sent: SentRequest = {
    requestId: loopbackRequest.requestId,
    idempotencyKey: loopbackRequest.idempotencyKey as string,
    projectId: loopbackRequest.projectId,
  };

  // 5. Send to the validated loopback daemon only. No redirects: a 3xx must never replay the token.
  activeRequests.add(sent.requestId);
  try {
    let httpResponse: Response;
    try {
      httpResponse = await fetch(`${daemonUrl}/v1/dispatch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loopbackRequest),
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (err: unknown) {
      const timedOut = err instanceof Error && err.name === 'TimeoutError';
      return failure('TRANSPORT_ERROR', 'Daemon unreachable or request failed', {
        errorCode: timedOut ? 'TIMEOUT' : 'OFFLINE_OR_UNAVAILABLE_SERVICE',
        requestId: sent.requestId,
        idempotencyKey: sent.idempotencyKey,
      });
    }

    // 6. Parse and strictly correlate the response.
    let parsedBody: unknown;
    try {
      const text = await httpResponse.text();
      if (text.length > MAX_RESPONSE_BYTES) {
        throw new Error('response too large');
      }
      parsedBody = JSON.parse(text);
    } catch {
      return failure('INVALID_JSON_RESPONSE', 'Daemon returned an unusable response body', {
        statusCode: httpResponse.status,
        requestId: sent.requestId,
        idempotencyKey: sent.idempotencyKey,
      });
    }

    const validated = validateDaemonResponse(httpResponse.status, parsedBody, sent);
    if (validated.kind === 'success') {
      return {
        success: true,
        statusCode: httpResponse.status,
        requestId: sent.requestId,
        idempotencyKey: sent.idempotencyKey,
        runId: validated.runId,
        lifecycleState: validated.lifecycleState,
        outputSummary: validated.outputSummary,
      };
    }
    if (validated.kind === 'rejected') {
      return failure('DAEMON_REJECTED', 'Daemon rejected the request', {
        errorCode: validated.errorCode,
        statusCode: httpResponse.status,
        requestId: sent.requestId,
        idempotencyKey: sent.idempotencyKey,
      });
    }
    return failure('MALFORMED_RESPONSE', `Daemon response failed validation: ${validated.reason}`, {
      statusCode: httpResponse.status,
      requestId: sent.requestId,
      idempotencyKey: sent.idempotencyKey,
    });
  } finally {
    activeRequests.delete(sent.requestId);
  }
}

// ---------------------------------------------------------------------------
// Read-only fixture evidence (M04) and test-only "Prepare Return"
// ---------------------------------------------------------------------------

const EVIDENCE_PATH = 'reports/m04-evidence.txt';

interface ValidatedEvidence {
  requestId: string;
  file: ReturnType<typeof BoundedFileResponseV1Schema.parse>;
  artifacts: Array<ReturnType<typeof ArtifactRecordV1Schema.parse>>;
  selection?: ReturnType<typeof ShipmentSelectionV1Schema.parse>;
  conversationId?: string;
}

/** Last validated evidence per request; in-memory fixture state only. */
const validatedEvidence = new Map<string, ValidatedEvidence>();

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Strictly validates a GET_CONTEXT success body; the worker never trusts daemon-supplied digests. */
async function validateEvidenceData(
  data: Record<string, unknown>,
  sent: SentRequest,
  relativePath: string
): Promise<{ ok: true; evidence: ValidatedEvidence } | { ok: false; reason: string }> {
  if (data.kind !== 'READ_ONLY_FIXTURE_EVIDENCE' || data.readOnly !== true) {
    return { ok: false, reason: 'EVIDENCE_KIND_INVALID' };
  }
  const prov = data.provenance as Record<string, unknown> | undefined;
  if (
    !prov ||
    prov.sourceKind !== 'FIXTURE_IN_MEMORY' ||
    prov.realProjectFile !== false ||
    prov.durableArtifactService !== false ||
    prov.composerCapability !== false ||
    prov.pluginDriverInvoked !== false
  ) {
    return { ok: false, reason: 'PROVENANCE_INVALID' };
  }
  const file = BoundedFileResponseV1Schema.safeParse(data.file);
  if (!file.success) return { ok: false, reason: 'FILE_SCHEMA_INVALID' };
  if (file.data.projectId !== sent.projectId || file.data.relativePath !== relativePath) {
    return { ok: false, reason: 'FILE_IDENTITY_MISMATCH' };
  }
  if (
    file.data.sizeBytes !== new TextEncoder().encode(file.data.content).length ||
    file.data.sha256.toLowerCase() !== (await sha256Hex(file.data.content))
  ) {
    return { ok: false, reason: 'FILE_DIGEST_MISMATCH' };
  }

  const artifacts: ValidatedEvidence['artifacts'] = [];
  const rawArtifacts = data.artifacts === undefined ? [] : data.artifacts;
  if (!Array.isArray(rawArtifacts)) return { ok: false, reason: 'ARTIFACTS_INVALID' };
  for (const raw of rawArtifacts) {
    const artifact = ArtifactRecordV1Schema.safeParse(raw);
    if (!artifact.success) return { ok: false, reason: 'ARTIFACT_SCHEMA_INVALID' };
    if (
      artifact.data.projectId !== sent.projectId ||
      artifact.data.immutableSnapshotSha256.toLowerCase() !== (await sha256Hex(artifact.data.contentSnapshot))
    ) {
      return { ok: false, reason: 'ARTIFACT_DIGEST_MISMATCH' };
    }
    artifacts.push(artifact.data);
  }

  let selection: ValidatedEvidence['selection'];
  if (data.selection !== undefined) {
    const parsed = ShipmentSelectionV1Schema.safeParse(data.selection);
    if (!parsed.success) return { ok: false, reason: 'SELECTION_SCHEMA_INVALID' };
    try {
      verifyShipmentProvenance(
        parsed.data,
        new Map(artifacts.map((a) => [a.artifactId as string, a]))
      );
    } catch {
      return { ok: false, reason: 'SELECTION_PROVENANCE_INVALID' };
    }
    if (
      parsed.data.selectedItems.length !== artifacts.length ||
      parsed.data.selectionApprovedByUser !== false
    ) {
      return { ok: false, reason: 'SELECTION_SET_MISMATCH' };
    }
    selection = parsed.data;
  } else if (artifacts.length > 0) {
    return { ok: false, reason: 'SELECTION_MISSING' };
  }

  const conversationId = typeof data.conversationId === 'string' ? data.conversationId : undefined;
  return {
    ok: true,
    evidence: { requestId: sent.requestId, file: file.data, artifacts, selection, conversationId },
  };
}

async function handleFetchEvidence(msg: Record<string, unknown>): Promise<object> {
  const daemonUrl = canonicalDaemonUrl(msg.daemonUrl);
  if (!daemonUrl) {
    return failure('INVALID_DAEMON_URL', 'Daemon URL must be canonical http://127.0.0.1:<port>');
  }
  const authToken = typeof msg.token === 'string' ? msg.token : '';
  if (authToken.length === 0) {
    return failure('MISSING_TOKEN', 'No authorization token supplied', {
      errorCode: 'MISSING_OR_INVALID_AUTHORIZATION',
    });
  }
  const requestIdValue = optionalId(msg.requestId, 'req.m04-ev-');
  if (typeof requestIdValue !== 'string') return requestIdValue;

  const relativePath = typeof msg.relativePath === 'string' ? msg.relativePath : EVIDENCE_PATH;
  const maxBytes = typeof msg.maxBytes === 'number' ? msg.maxBytes : 128;
  const maxLines = typeof msg.maxLines === 'number' ? msg.maxLines : 8;

  const browserRequest = BrowserRequestV1Schema.parse({
    schemaVersion: 1,
    requestId: createBrowserRequestId(requestIdValue),
    action: 'GET_CONTEXT',
    projectId: createProjectId(FIXTURE_PROJECT_ID),
    payload: { relativePath, maxBytes, maxLines },
    conversationId: DEFAULT_CONVERSATION_ID,
    timestamp: new Date().toISOString(),
  });
  const loopbackRequest = LoopbackHttpRequestV1Schema.parse({
    schemaVersion: 1,
    requestId: browserRequest.requestId,
    authToken,
    action: browserRequest.action,
    projectId: browserRequest.projectId,
    payload: browserRequest.payload,
  });
  const sent: SentRequest = {
    requestId: loopbackRequest.requestId,
    idempotencyKey: '',
    projectId: loopbackRequest.projectId,
  };

  let httpResponse: Response;
  try {
    httpResponse = await fetch(`${daemonUrl}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(loopbackRequest),
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
  } catch (err: unknown) {
    const timedOut = err instanceof Error && err.name === 'TimeoutError';
    return failure('TRANSPORT_ERROR', 'Daemon unreachable or request failed', {
      errorCode: timedOut ? 'TIMEOUT' : 'OFFLINE_OR_UNAVAILABLE_SERVICE',
      requestId: sent.requestId,
    });
  }

  let parsedBody: unknown;
  try {
    const text = await httpResponse.text();
    if (text.length > MAX_RESPONSE_BYTES) throw new Error('response too large');
    parsedBody = JSON.parse(text);
  } catch {
    return failure('INVALID_JSON_RESPONSE', 'Daemon returned an unusable response body', {
      statusCode: httpResponse.status,
      requestId: sent.requestId,
    });
  }

  const envelope = LoopbackHttpResponseV1Schema.safeParse(parsedBody);
  if (!envelope.success) {
    return failure('MALFORMED_RESPONSE', 'Daemon response failed validation: ENVELOPE_SCHEMA_INVALID', {
      statusCode: httpResponse.status,
      requestId: sent.requestId,
    });
  }
  const response = envelope.data;
  if (response.requestId !== sent.requestId || response.statusCode !== httpResponse.status) {
    return failure('MALFORMED_RESPONSE', 'Daemon response failed validation: CORRELATION_MISMATCH', {
      statusCode: httpResponse.status,
      requestId: sent.requestId,
    });
  }
  if (httpResponse.status >= 400) {
    const error = ContractErrorV1Schema.safeParse(response.error);
    if (response.data !== undefined || !error.success || error.data.correlationId !== sent.requestId) {
      return failure('MALFORMED_RESPONSE', 'Daemon response failed validation: ERROR_INVALID', {
        statusCode: httpResponse.status,
        requestId: sent.requestId,
      });
    }
    return failure('DAEMON_REJECTED', 'Daemon rejected the request', {
      errorCode: error.data.errorCode,
      statusCode: httpResponse.status,
      requestId: sent.requestId,
    });
  }
  if (httpResponse.status !== 200 || response.error !== undefined || !response.data) {
    return failure('MALFORMED_RESPONSE', 'Daemon response failed validation: SUCCESS_SHAPE_INVALID', {
      statusCode: httpResponse.status,
      requestId: sent.requestId,
    });
  }

  const checked = await validateEvidenceData(response.data, sent, relativePath);
  if (!checked.ok) {
    return failure('MALFORMED_RESPONSE', `Daemon response failed validation: ${checked.reason}`, {
      statusCode: httpResponse.status,
      requestId: sent.requestId,
    });
  }
  validatedEvidence.set(sent.requestId, checked.evidence);
  return {
    success: true,
    statusCode: httpResponse.status,
    requestId: sent.requestId,
    file: checked.evidence.file,
    artifactIds: checked.evidence.artifacts.map((a) => a.artifactId),
    hasSelection: checked.evidence.selection !== undefined,
  };
}

/**
 * TEST-ONLY. Builds a ReturnCargoV1 from already-validated evidence after an explicit user click.
 * It performs NO composer insertion, attaches nothing and submits nothing (K12 is not exercised).
 */
async function handlePrepareReturn(msg: Record<string, unknown>): Promise<object> {
  const requestId = typeof msg.requestId === 'string' ? msg.requestId : '';
  const evidence = validatedEvidence.get(requestId);
  if (!evidence || !evidence.selection || !evidence.conversationId || evidence.artifacts.length === 0) {
    return failure('EVIDENCE_REQUIRED', 'Prepare Return requires previously validated evidence with a selection');
  }
  const selection = evidence.selection;
  const selectedIds = new Set(selection.selectedItems.map((i) => i.artifactId as string));
  const selectedArtifacts = evidence.artifacts.filter((a) => selectedIds.has(a.artifactId as string));
  if (selectedArtifacts.length !== selectedIds.size) {
    return failure('EVIDENCE_REQUIRED', 'Selected artifacts are not all present');
  }
  const approvedSelection = ShipmentSelectionV1Schema.parse({ ...selection, selectionApprovedByUser: true });
  const cargo = ReturnCargoV1Schema.parse({
    schemaVersion: 1,
    shipmentId: createShipmentId(selection.shipmentId),
    runId: createRunId(selection.runId),
    conversationId: evidence.conversationId,
    userApproved: true,
    markdownSnippet: selection.markdownPresentation,
    selectedArtifactIds: selection.selectedItems.map((i) => i.artifactId),
    generatedAt: new Date().toISOString(),
  });
  return {
    success: true,
    requestId,
    cargo,
    selection: approvedSelection,
    artifacts: selectedArtifacts,
    // Prepared cargo is data only; no browser delivery happened.
    deliveryStatus: 'PREPARED_NOT_DELIVERED',
    composerInsertion: 'NOT_PERFORMED',
    submitted: false,
  };
}
