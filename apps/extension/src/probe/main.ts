/**
 * Probe Page Controller for M03 Walking Skeleton.
 * Invariant: Clicking the button is the explicit user-mediated dispatch action.
 * Does not automatically dispatch on page load.
 */

window.addEventListener('DOMContentLoaded', () => {
  const dispatchButton = document.getElementById('dispatch-button') as HTMLButtonElement;
  const resultArea = document.getElementById('result-area') as HTMLDivElement;
  const statusArea = document.getElementById('status-area') as HTMLDivElement;

  if (!dispatchButton || !resultArea || !statusArea) {
    console.error('[probe] Required UI elements not found in probe DOM');
    return;
  }

  statusArea.textContent = 'READY';

  dispatchButton.addEventListener('click', async () => {
    statusArea.textContent = 'DISPATCHING';
    resultArea.textContent = '';

    // Read test configuration from URL query params or defaults
    const urlParams = new URLSearchParams(window.location.search);
    const daemonUrl = urlParams.get('daemonUrl') || 'http://127.0.0.1:49772';
    const token = urlParams.get('token') || 'fixture-token-m03';
    const requestId = urlParams.get('requestId') || undefined;
    const idempotencyKey = urlParams.get('idempotencyKey') || undefined;

    try {
      const response = await chrome.runtime.sendMessage({
        action: 'DISPATCH_FIXTURE_PROMPT',
        daemonUrl,
        token,
        requestId,
        idempotencyKey,
      });

      if (response && response.success) {
        statusArea.textContent = 'SUCCESS';
        resultArea.textContent = response.outputSummary || 'OK';
      } else {
        statusArea.textContent = `ERROR: ${JSON.stringify(response?.error ?? 'Unknown error')}`;
        resultArea.textContent = '';
      }
    } catch (err: unknown) {
      statusArea.textContent = `FATAL: ${err instanceof Error ? err.message : String(err)}`;
      resultArea.textContent = '';
    }
  });
});
