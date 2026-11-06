/**
 * B05 composer insertion (C01). This function is NOT a content script and is never declared in the manifest: the secure worker passes it to
 * chrome.scripting.executeScript as `func` (ISOLATED world, one tab, main frame only), so Chrome serialises it. It must therefore stay fully
 * self-contained: no imports, no module-level references, no chrome.* API.
 *
 * Contract. It writes `text` into the page's single supported composer as a DRAFT and nothing else:
 *  - top-level document only, and only the document the worker captured from (the per-document nonce kept in the isolated world by the capture
 *    function must equal `expectedNonce`; a reloaded or replaced document has none);
 *  - exactly one visible, enabled, writable <textarea id="prompt-textarea"> that is EMPTY. Any other editor (rich contenteditable, input, iframe
 *    composer, hidden or duplicate target) is COMPOSER_UNSUPPORTED/COMPOSER_UNAVAILABLE and nothing is changed; a non-empty draft is never touched;
 *  - literal text only: the value property is set (never innerHTML, never execCommand, never a clipboard), then ONE input event is dispatched so the
 *    page's own listeners notice the draft;
 *  - it never presses Enter, never clicks, never submits a form, never focuses a send control;
 *  - the value is read back; a readback that differs from `text` (a textarea normalises CR LF to LF) is rolled back to the empty draft and refused.
 * The result carries a fixed code only, plus the readback text on success so the worker can compare it again.
 */
export interface InsertResult {
  ok: boolean;
  code?: string;
  readback?: string;
}

export function insertInPage(text: string, expectedNonce: string): InsertResult {
  const w = window as unknown as Record<string, unknown>;
  if (window !== window.top) return { ok: false, code: 'NOT_TOP_FRAME' };
  if (typeof w.__centcomDocNonce !== 'string' || w.__centcomDocNonce !== expectedNonce) return { ok: false, code: 'DOCUMENT_CHANGED' };
  const hits = document.querySelectorAll('[id="prompt-textarea"]');
  if (hits.length !== 1) return { ok: false, code: 'COMPOSER_UNAVAILABLE' };
  const el = hits[0];
  if (!(el instanceof HTMLTextAreaElement)) return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
  if (el.disabled || el.readOnly || el.getClientRects().length === 0 || getComputedStyle(el).visibility === 'hidden') return { ok: false, code: 'COMPOSER_UNAVAILABLE' };
  if (el.value !== '') return { ok: false, code: 'COMPOSER_NOT_EMPTY' };
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  if (typeof setter !== 'function') return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
  setter.call(el, text);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  const readback = el.value;
  if (readback !== text) {
    setter.call(el, '');
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return { ok: false, code: 'READBACK_MISMATCH' };
  }
  return { ok: true, readback };
}
