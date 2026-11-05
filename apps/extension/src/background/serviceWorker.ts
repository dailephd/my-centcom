import {
  BrowserRequestV1Schema,
  LoopbackHttpRequestV1Schema,
  LoopbackHttpResponseV1Schema,
  createProjectId,
  createPluginId,
  createOperationId,
  createBrowserRequestId,
  createIdempotencyKey,
  BrowserRequestId,
  IdempotencyKey,
} from '@my-centcom/contracts';

/**
 * Manifest V3 Extension Service Worker for M03 Walking Skeleton.
 * Bridges probe-page user actions -> content script selection -> daemon loopback HTTP.
 */

// In-memory request correlation cache
const activeRequests = new Map<string, { requestId: BrowserRequestId; idempotencyKey: IdempotencyKey }>();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Check extension origin
  if (sender.id && sender.id !== chrome.runtime.id) {
    sendResponse({
      success: false,
      error: 'Unauthorized sender: message rejected from non-extension context',
    });
    return true;
  }

  if (message?.action === 'GET_WORKER_INFO') {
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

  if (message?.action === 'DISPATCH_FIXTURE_PROMPT') {
    handleDispatch(message)
      .then((res) => sendResponse(res))
      .catch((err) =>
        sendResponse({
          success: false,
          errorType: 'UNHANDLED_EXCEPTION',
          error: { message: err instanceof Error ? err.message : String(err) },
        })
      );
    return true; // Keep channel open for async response
  }

  return false;
});

interface DispatchMessagePayload {
  daemonUrl?: string;
  token?: string;
  targetTabId?: number;
  requestId?: string;
  idempotencyKey?: string;
}

async function handleDispatch(msg: DispatchMessagePayload) {
  const daemonUrl = (msg.daemonUrl || 'http://127.0.0.1:49772').replace(/\/+$/, '');
  const authToken = msg.token || '';

  // 1. Locate target tab with content script
  let targetTabId = msg.targetTabId;
  if (!targetTabId) {
    const tabs = await chrome.tabs.query({
      url: ['http://127.0.0.1/*', 'http://localhost/*'],
    });
    if (tabs.length > 0 && tabs[0].id) {
      targetTabId = tabs[0].id;
    }
  }

  if (!targetTabId) {
    return {
      success: false,
      errorType: 'TARGET_TAB_NOT_FOUND',
      error: 'No target tab matching http://127.0.0.1/* found with fixture content script',
    };
  }

  // 2. Request selected text from content script
  let captureResponse: {
    success: boolean;
    text?: string;
    conversationId?: string;
    error?: string;
  };

  try {
    captureResponse = await chrome.tabs.sendMessage(targetTabId, {
      action: 'CAPTURE_SELECTION',
    });
  } catch (err) {
    return {
      success: false,
      errorType: 'CONTENT_SCRIPT_COMMUNICATION_ERROR',
      error: `Failed to communicate with content script: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!captureResponse || !captureResponse.success || !captureResponse.text) {
    return {
      success: false,
      errorType: 'SELECTION_CAPTURE_FAILED',
      error: captureResponse?.error || 'Content script failed to capture sentinel text',
    };
  }

  // 3. Construct BrowserRequestV1
  const requestId = msg.requestId
    ? createBrowserRequestId(msg.requestId)
    : createBrowserRequestId(`req.m03-${crypto.randomUUID()}`);

  const idempotencyKey = msg.idempotencyKey
    ? createIdempotencyKey(msg.idempotencyKey)
    : createIdempotencyKey(`idem.m03-${crypto.randomUUID()}`);

  const browserRequest = BrowserRequestV1Schema.parse({
    schemaVersion: 1,
    requestId,
    action: 'DISPATCH_PROMPT',
    projectId: createProjectId('project.m03-fixture'),
    pluginId: createPluginId('plugin.m03-fake'),
    operationId: createOperationId('run-sentinel'),
    payload: { prompt: captureResponse.text },
    conversationId: captureResponse.conversationId || 'conversation.m03-fixture',
    timestamp: new Date().toISOString(),
  });

  // 4. Construct LoopbackHttpRequestV1
  const loopbackRequest = LoopbackHttpRequestV1Schema.parse({
    schemaVersion: 1,
    requestId: browserRequest.requestId,
    authToken,
    action: browserRequest.action,
    projectId: browserRequest.projectId,
    pluginId: browserRequest.pluginId,
    operationId: browserRequest.operationId,
    payload: browserRequest.payload,
    idempotencyKey,
  });

  // 5. Fetch loopback daemon
  const targetEndpoint = `${daemonUrl}/v1/dispatch`;
  let fetchResponse: Response;

  try {
    fetchResponse = await fetch(targetEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(loopbackRequest),
    });
  } catch (err: unknown) {
    // Daemon offline / network transport error
    const errorObj = err instanceof Error ? err : new Error(String(err));
    return {
      success: false,
      errorType: 'TRANSPORT_ERROR',
      error: {
        name: errorObj.name,
        message: errorObj.message,
        errorCode: 'OFFLINE_OR_UNAVAILABLE_SERVICE',
      },
      requestId: loopbackRequest.requestId,
      idempotencyKey: loopbackRequest.idempotencyKey,
    };
  }

  // 6. Parse and validate daemon response
  let responseJson: Record<string, unknown>;
  try {
    responseJson = (await fetchResponse.json()) as Record<string, unknown>;
  } catch {
    return {
      success: false,
      errorType: 'INVALID_JSON_RESPONSE',
      statusCode: fetchResponse.status,
      error: 'Daemon returned non-JSON response body',
      requestId: loopbackRequest.requestId,
    };
  }

  if (fetchResponse.ok) {
    const validated = LoopbackHttpResponseV1Schema.safeParse(responseJson);
    if (!validated.success) {
      return {
        success: false,
        errorType: 'SCHEMA_VALIDATION_ERROR',
        error: `Daemon response failed LoopbackHttpResponseV1 schema: ${validated.error.message}`,
        rawResponse: responseJson,
        requestId: loopbackRequest.requestId,
      };
    }

    const data = validated.data.data;
    const outputSummary =
      (data?.outputSummary as string) ||
      ((data?.result as Record<string, unknown>)?.outputSummary as string) ||
      '';

    return {
      success: true,
      statusCode: fetchResponse.status,
      requestId: validated.data.requestId,
      idempotencyKey: loopbackRequest.idempotencyKey,
      outputSummary,
      data,
    };
  }

  // Handle daemon rejection (401, 403, 400, 409, etc.)
  return {
    success: false,
    statusCode: fetchResponse.status,
    requestId: loopbackRequest.requestId,
    idempotencyKey: loopbackRequest.idempotencyKey,
    error: responseJson.error || responseJson,
  };
}
