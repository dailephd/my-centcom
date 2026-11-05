/**
 * Probe Page Controller for the M03/M04 fixture path.
 * Invariants:
 *  - Nothing is dispatched on page load.
 *  - Dispatch is disabled until the user has explicitly obtained a successful preview.
 *  - Only fixed, worker-controlled status codes are rendered; raw daemon payloads are never shown.
 */

interface PreviewState {
  tabId: number;
  sourceUrl: string;
  conversationId: string;
  fingerprint: string;
}

interface WorkerFailure {
  errorType?: unknown;
  errorCode?: unknown;
  statusCode?: unknown;
}

function describeFailure(response: WorkerFailure | undefined): string {
  const type = typeof response?.errorType === 'string' ? response.errorType : 'UNKNOWN_ERROR';
  const code = typeof response?.errorCode === 'string' ? ` ${response.errorCode}` : '';
  const status = typeof response?.statusCode === 'number' ? ` (HTTP ${response.statusCode})` : '';
  return `${type}${code}${status}`;
}

window.addEventListener('DOMContentLoaded', () => {
  const previewButton = document.getElementById('preview-button') as HTMLButtonElement | null;
  const dispatchButton = document.getElementById('dispatch-button') as HTMLButtonElement | null;
  const resultArea = document.getElementById('result-area') as HTMLDivElement | null;
  const statusArea = document.getElementById('status-area') as HTMLDivElement | null;
  const previewArea = document.getElementById('preview-area') as HTMLDivElement | null;

  if (!previewButton || !dispatchButton || !resultArea || !statusArea || !previewArea) {
    console.error('[probe] Required UI elements not found in probe DOM');
    return;
  }

  // Test configuration from URL query params. No default daemon port is assumed.
  const urlParams = new URLSearchParams(window.location.search);
  const daemonUrl = urlParams.get('daemonUrl') ?? '';
  const token = urlParams.get('token') ?? '';
  const targetTabParam = urlParams.get('targetTabId');
  const targetTabId =
    targetTabParam !== null && /^[0-9]+$/.test(targetTabParam) ? Number(targetTabParam) : undefined;

  let preview: PreviewState | undefined;
  // One identity pair per preview: repeated Dispatch clicks are idempotent retries,
  // while a new preview begins a new logical operation.
  let requestId: string | undefined;
  let idempotencyKey: string | undefined;

  const resetPreview = () => {
    preview = undefined;
    dispatchButton.disabled = true;
    previewArea.textContent = '';
    previewArea.removeAttribute('data-fingerprint');
    previewArea.removeAttribute('data-tab-id');
  };

  statusArea.textContent = 'READY';

  previewButton.addEventListener('click', async () => {
    statusArea.textContent = 'PREVIEWING';
    resultArea.textContent = '';
    resetPreview();

    try {
      const response = await chrome.runtime.sendMessage({
        action: 'PREVIEW_FIXTURE_SELECTION',
        targetTabId,
      });

      if (response && response.success === true && response.preview) {
        const p = response.preview;
        preview = {
          tabId: p.tabId,
          sourceUrl: p.sourceUrl,
          conversationId: p.conversationId,
          fingerprint: p.fingerprint,
        };
        previewArea.textContent = String(p.text);
        previewArea.setAttribute('data-fingerprint', String(p.fingerprint));
        previewArea.setAttribute('data-tab-id', String(p.tabId));
        requestId = urlParams.get('requestId') || `req.m04-${crypto.randomUUID()}`;
        idempotencyKey = urlParams.get('idempotencyKey') || `idem.m04-${crypto.randomUUID()}`;
        dispatchButton.disabled = false;
        statusArea.textContent = 'PREVIEWED';
      } else {
        statusArea.textContent = `PREVIEW_ERROR: ${describeFailure(response)}`;
      }
    } catch {
      statusArea.textContent = 'PREVIEW_ERROR: MESSAGE_FAILED';
    }
  });

  // --- M04 read-only evidence + test-only Prepare Return (no composer interaction) ---
  const evidenceButton = document.getElementById('evidence-button') as HTMLButtonElement | null;
  const prepareButton = document.getElementById('prepare-return-button') as HTMLButtonElement | null;
  const evidenceArea = document.getElementById('evidence-area') as HTMLDivElement | null;
  const cargoArea = document.getElementById('cargo-area') as HTMLDivElement | null;
  let evidenceRequestId: string | undefined;

  if (evidenceButton && prepareButton && evidenceArea && cargoArea) {
    evidenceButton.addEventListener('click', async () => {
      statusArea.textContent = 'FETCHING_EVIDENCE';
      evidenceArea.textContent = '';
      cargoArea.textContent = '';
      prepareButton.disabled = true;
      try {
        const response = await chrome.runtime.sendMessage({
          action: 'FETCH_FIXTURE_EVIDENCE',
          daemonUrl,
          token,
          requestId: urlParams.get('evidenceRequestId') || undefined,
          relativePath: urlParams.get('evidencePath') || undefined,
        });
        if (response && response.success === true) {
          evidenceRequestId = String(response.requestId);
          evidenceArea.textContent = String(response.file.content);
          evidenceArea.setAttribute('data-sha256', String(response.file.sha256));
          evidenceArea.setAttribute('data-request-id', evidenceRequestId);
          prepareButton.disabled = response.hasSelection !== true;
          statusArea.textContent = 'EVIDENCE_OK';
        } else {
          statusArea.textContent = `EVIDENCE_ERROR: ${describeFailure(response)}`;
        }
      } catch {
        statusArea.textContent = 'EVIDENCE_ERROR: MESSAGE_FAILED';
      }
    });

    prepareButton.addEventListener('click', async () => {
      if (!evidenceRequestId) {
        statusArea.textContent = 'ERROR: EVIDENCE_REQUIRED';
        return;
      }
      try {
        const response = await chrome.runtime.sendMessage({
          action: 'PREPARE_FIXTURE_RETURN',
          requestId: evidenceRequestId,
        });
        if (response && response.success === true) {
          cargoArea.textContent = String(response.cargo.markdownSnippet);
          cargoArea.setAttribute('data-cargo', JSON.stringify(response));
          statusArea.textContent = `RETURN_PREPARED: ${response.deliveryStatus}`;
        } else {
          statusArea.textContent = `PREPARE_ERROR: ${describeFailure(response)}`;
        }
      } catch {
        statusArea.textContent = 'PREPARE_ERROR: MESSAGE_FAILED';
      }
    });
  }

  dispatchButton.addEventListener('click', async () => {
    if (!preview) {
      statusArea.textContent = 'ERROR: PREVIEW_REQUIRED';
      return;
    }

    statusArea.textContent = 'DISPATCHING';
    resultArea.textContent = '';
    dispatchButton.disabled = true;
    previewButton.disabled = true;

    try {
      const response = await chrome.runtime.sendMessage({
        action: 'DISPATCH_FIXTURE_PROMPT',
        daemonUrl,
        token,
        preview,
        requestId,
        idempotencyKey,
      });

      if (response && response.success === true) {
        statusArea.textContent = 'SUCCESS';
        resultArea.textContent = typeof response.outputSummary === 'string' ? response.outputSummary : 'OK';
        dispatchButton.disabled = false;
      } else {
        statusArea.textContent = `ERROR: ${describeFailure(response)}`;
        resultArea.textContent = '';
        if (response?.errorType === 'STALE_REQUEST_OR_SELECTION') {
          // A stale preview must be replaced by a new explicit preview before any further dispatch.
          resetPreview();
        } else {
          dispatchButton.disabled = false;
        }
      }
    } catch {
      statusArea.textContent = 'FATAL: MESSAGE_FAILED';
      resultArea.textContent = '';
      dispatchButton.disabled = false;
    } finally {
      previewButton.disabled = false;
    }
  });
});
