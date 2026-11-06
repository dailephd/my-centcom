/**
 * Composer insertion (C01), B05 + SW-060 editor adapter. This function is NOT a content script and is never declared in the manifest: the secure worker
 * passes it to chrome.scripting.executeScript as `func` (ISOLATED world, one tab, main frame only), so Chrome serialises it. It must therefore stay fully
 * self-contained: no imports, no module-level references, no chrome.* API.
 *
 * Contract. It writes `text` into the page's single supported composer as a DRAFT and nothing else:
 *  - top-level document only, and only the document the worker captured from (the per-document nonce kept in the isolated world by the capture
 *    function must equal `expectedNonce`; a reloaded or replaced document has none);
 *  - exactly ONE element with id "prompt-textarea", visible and enabled, and EMPTY. Two editor classes are understood:
 *      TEXTAREA        a <textarea>: the value property is set;
 *      CONTENTEDITABLE a rich-text style editor (contenteditable "true" or ""): literal text nodes are appended, one block (<p>) per line, with no HTML parsing
 *                      anywhere. Only the framework's empty placeholder block is replaced. It is NOT proven against the real site's editor.
 *    Anything else (input, plaintext-only, iframe composer, missing, hidden, duplicate, read-only) is refused and nothing is changed; a non-empty draft is
 *    never touched;
 *  - it never presses Enter, never clicks, never submits a form, never focuses anything and never reads or writes the clipboard;
 *  - the editor content is read back; text the editor cannot hold exactly (a textarea normalises CR LF to LF) reads back
 *    different and is ROLLED BACK to the original empty state and refused (the block editor keeps CR characters as text; a textarea cannot). INSERTED is
 *    only ever reported for an exact readback.
 * The result carries a fixed code only, plus the readback text on success so the worker can compare it again.
 */
export interface InsertResult {
  ok: boolean;
  code?: string;
  readback?: string;
  editor?: 'TEXTAREA' | 'CONTENTEDITABLE';
}

export function insertInPage(text: string, expectedNonce: string): InsertResult {
  const w = window as unknown as Record<string, unknown>;
  if (window !== window.top) return { ok: false, code: 'NOT_TOP_FRAME' };
  if (typeof w.__centcomDocNonce !== 'string' || w.__centcomDocNonce !== expectedNonce) return { ok: false, code: 'DOCUMENT_CHANGED' };
  const hits = document.querySelectorAll('[id="prompt-textarea"]');
  if (hits.length !== 1) return { ok: false, code: 'COMPOSER_UNAVAILABLE' };
  const el = hits[0];
  const fire = (): void => { el.dispatchEvent(new Event('input', { bubbles: true })); };
  const visible = el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';

  if (el instanceof HTMLTextAreaElement) {
    if (el.disabled || el.readOnly || !visible) return { ok: false, code: 'COMPOSER_UNAVAILABLE' };
    if (el.value !== '') return { ok: false, code: 'COMPOSER_NOT_EMPTY' };
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    if (typeof setter !== 'function') return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
    setter.call(el, text);
    fire();
    const readback = el.value;
    if (readback !== text) {
      setter.call(el, '');
      fire();
      return { ok: false, code: 'READBACK_MISMATCH' };
    }
    return { ok: true, readback, editor: 'TEXTAREA' };
  }

  const ce = el.getAttribute('contenteditable');
  if (el instanceof HTMLElement && (ce === 'true' || ce === '') && el.isContentEditable) {
    if (el.getAttribute('aria-disabled') === 'true' || el.getAttribute('aria-readonly') === 'true' || !visible) return { ok: false, code: 'COMPOSER_UNAVAILABLE' };
    // empty means: no text at all and nothing but (at most) one placeholder block that holds only line breaks
    const blocks = Array.from(el.children);
    const placeholderOnly = blocks.length === 0 || (blocks.length === 1 && blocks[0].textContent === '' && blocks[0].querySelectorAll('*:not(br)').length === 0);
    if (el.textContent !== '' || !placeholderOnly || el.childNodes.length !== blocks.length) return { ok: false, code: 'COMPOSER_NOT_EMPTY' };
    const saved = Array.from(el.childNodes);
    const lines = text.split('\n');
    const made: HTMLElement[] = lines.map((line) => {
      const p = document.createElement('p');
      if (line.length === 0) p.appendChild(document.createElement('br'));
      else p.appendChild(document.createTextNode(line));
      return p;
    });
    el.replaceChildren(...made);
    fire();
    const readback = Array.from(el.children).map((b) => b.textContent ?? '').join('\n');
    const shapeOk = el.children.length === lines.length && el.childNodes.length === lines.length;
    if (readback !== text || !shapeOk) {
      el.replaceChildren(...saved);
      fire();
      return { ok: false, code: 'READBACK_MISMATCH' };
    }
    return { ok: true, readback, editor: 'CONTENTEDITABLE' };
  }
  return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
}
