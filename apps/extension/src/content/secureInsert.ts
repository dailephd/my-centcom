/**
 * Composer insertion (C01), B05 + SW-060 editor adapter + SW-061 ProseMirror adapter. This function is NOT a content script and is never declared in the
 * manifest: the secure worker passes it to chrome.scripting.executeScript as `func` (ISOLATED world, one tab, main frame only), so Chrome serialises it.
 * It must therefore stay fully self-contained: no imports, no module-level references, no chrome.* API.
 *
 * Contract. It writes `text` into the page's single supported composer as a DRAFT and nothing else:
 *  - top-level document only, and only the document the worker captured from (the per-document nonce kept in the isolated world by the capture
 *    function must equal `expectedNonce`; a reloaded or replaced document has none);
 *  - exactly ONE candidate composer. A candidate is either an element with id "prompt-textarea" (the legacy shape) or a ProseMirror editor: a DIV with
 *    class "ProseMirror", role "textbox", aria-multiline "true" and contenteditable "true"/"". The real chatgpt.com composer is the latter and carries NO
 *    id (SW-061: the id-only lookup found nothing and reported COMPOSER_UNAVAILABLE). Any other contenteditable is never a candidate. Zero candidates
 *    (COMPOSER_UNAVAILABLE), several (COMPOSER_AMBIGUOUS), or one that is hidden, disabled or read-only are refused and nothing is changed. Editors:
 *      TEXTAREA        a <textarea>: the value property is set;
 *      PROSEMIRROR     the validated ProseMirror editor: literal text nodes, one <p> per line, no HTML parsing anywhere. ProseMirror's own DOM observer
 *                      turns that mutation into an editor transaction; the editor is given time to settle, the DOM is then read back, AND the editor's
 *                      empty-placeholder marker (data-empty-paragraph) must have cleared, which is the evidence that the editor model, not only the DOM,
 *                      holds the text;
 *      CONTENTEDITABLE any other id "prompt-textarea" contenteditable block editor: same literal-text mechanism and the same settle and readback.
 *    A non-empty draft is never touched;
 *  - it never presses Enter, never clicks, never submits a form, never focuses anything and never reads or writes the clipboard;
 *  - the editor content is read back after it settled. Anything but an exact, stable readback is ROLLED BACK to the original empty state and the
 *    result says truthfully whether the original state really came back (`restored`). INSERTED is only ever reported for an exact readback.
 * The result carries a fixed code only (plus a fixed-vocabulary, count-only `detail`), and the readback text on success so the worker can compare it again.
 */
export interface InsertResult {
  ok: boolean;
  code?: string;
  readback?: string;
  editor?: 'TEXTAREA' | 'CONTENTEDITABLE' | 'PROSEMIRROR';
  /** Failure after the page was touched only: true when the original empty state was verified back, false when it was not. */
  restored?: boolean;
  /** Count-only diagnostic token, e.g. "CANDIDATES=0". Never page text. */
  detail?: string;
}

export async function insertInPage(text: string, expectedNonce: string): Promise<InsertResult> {
  const w = window as unknown as Record<string, unknown>;
  if (window !== window.top) return { ok: false, code: 'NOT_TOP_FRAME' };
  if (typeof w.__centcomDocNonce !== 'string' || w.__centcomDocNonce !== expectedNonce) return { ok: false, code: 'DOCUMENT_CHANGED' };

  const candidates = new Set<Element>(Array.from(document.querySelectorAll('[id="prompt-textarea"]')));
  for (const e of Array.from(document.querySelectorAll('div.ProseMirror[role="textbox"]'))) {
    const c = e.getAttribute('contenteditable');
    if (e.getAttribute('aria-multiline') === 'true' && (c === 'true' || c === '')) candidates.add(e);
  }
  if (candidates.size === 0) return { ok: false, code: 'COMPOSER_UNAVAILABLE', detail: 'CANDIDATES=0' };
  if (candidates.size > 1) return { ok: false, code: 'COMPOSER_AMBIGUOUS', detail: `CANDIDATES=${candidates.size}` };
  const el = Array.from(candidates)[0];
  const fire = (): void => { el.dispatchEvent(new Event('input', { bubbles: true })); };
  const visible = el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
  const sleep = (ms: number): Promise<void> => new Promise((r) => { setTimeout(r, ms); });

  if (el instanceof HTMLTextAreaElement) {
    if (el.disabled || el.readOnly || !visible) return { ok: false, code: 'COMPOSER_UNAVAILABLE', detail: 'CANDIDATE_NOT_USABLE' };
    if (el.value !== '') return { ok: false, code: 'COMPOSER_NOT_EMPTY' };
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    if (typeof setter !== 'function') return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
    setter.call(el, text);
    fire();
    const readback = el.value;
    if (readback !== text) {
      setter.call(el, '');
      fire();
      return { ok: false, code: 'READBACK_MISMATCH', restored: el.value === '' };
    }
    return { ok: true, readback, editor: 'TEXTAREA' };
  }

  const ce = el.getAttribute('contenteditable');
  if (el instanceof HTMLElement && (ce === 'true' || ce === '') && el.isContentEditable) {
    if (el.getAttribute('aria-disabled') === 'true' || el.getAttribute('aria-readonly') === 'true' || !visible) return { ok: false, code: 'COMPOSER_UNAVAILABLE', detail: 'CANDIDATE_NOT_USABLE' };
    const isPm = el.tagName === 'DIV' && el.classList.contains('ProseMirror') && el.getAttribute('role') === 'textbox';
    // empty means: no text at all and nothing but (at most) one placeholder block that holds only line breaks
    const emptyShape = (): boolean => {
      const blocks = Array.from(el.children);
      const placeholderOnly = blocks.length === 0 || (blocks.length === 1 && blocks[0].textContent === '' && blocks[0].querySelectorAll('*:not(br)').length === 0);
      return el.textContent === '' && placeholderOnly && el.childNodes.length === blocks.length;
    };
    if (!emptyShape()) return { ok: false, code: 'COMPOSER_NOT_EMPTY' };
    const marker = '[data-empty-paragraph="true"]';
    const hadMarker = el.querySelector(marker) !== null;
    const saved = Array.from(el.childNodes);
    const lines = text.split('\n');
    const made: HTMLElement[] = lines.map((line) => {
      const p = document.createElement('p');
      if (line.length === 0) p.appendChild(document.createElement('br'));
      else p.appendChild(document.createTextNode(line));
      return p;
    });
    const read = (): { dom: string; shapeOk: boolean } => ({
      dom: Array.from(el.children).map((b) => b.textContent ?? '').join('\n'),
      shapeOk: el.children.length === lines.length && el.childNodes.length === lines.length,
    });
    // The editor owns its DOM: wait until it has processed the mutation. Bounded; settled = the exact text is there and (for the marker-bearing
    // ProseMirror placeholder) the editor has cleared its own empty marker.
    const accepted = async (): Promise<boolean> => {
      for (let i = 0; i < 12; i += 1) {
        await sleep(i === 0 ? 0 : 40);
        if (!el.isConnected) return false;
        const r = read();
        if (r.dom === text && r.shapeOk && (!hadMarker || text === '' || el.querySelector(marker) === null)) return true;
      }
      return false;
    };
    // Reuse the editor's own empty paragraph for the first line (its empty-placeholder marker is then the editor's to clear, so the marker is a real
    // acceptance signal); only the remaining lines are new blocks. Without an existing paragraph every block is new.
    const first = el.children.length === 1 && el.firstChild === el.firstElementChild && el.firstElementChild?.tagName === 'P' ? el.firstElementChild : null;
    const firstKids = first ? Array.from(first.childNodes) : [];
    if (first) { first.replaceChildren(...Array.from(made[0].childNodes)); el.append(...made.slice(1)); } else el.replaceChildren(...made);
    fire();
    if (await accepted()) {
      await sleep(60); // it must also STAY: an editor that reverts the foreign mutation shows the empty state again moments later
      const r = read();
      if (el.isConnected && r.dom === text && r.shapeOk && (!hadMarker || text === '' || el.querySelector(marker) === null)) {
        return { ok: true, readback: r.dom, editor: isPm ? 'PROSEMIRROR' : 'CONTENTEDITABLE' };
      }
    }
    // not exactly held: put the original empty state back and verify it truly came back
    let restored = false;
    if (el.isConnected) {
      if (first) first.replaceChildren(...firstKids); // the reused paragraph goes back to exactly what it held, wherever it is now
      if (first && first.parentNode === el && el.firstChild === first) { while (el.lastChild !== first) el.removeChild(el.lastChild as Node); } else el.replaceChildren(...saved);
      fire();
      for (let i = 0; i < 8 && !restored; i += 1) {
        await sleep(i === 0 ? 0 : 40);
        restored = el.isConnected && emptyShape() && (!hadMarker || el.querySelector(marker) !== null);
      }
    }
    return { ok: false, code: 'READBACK_MISMATCH', restored };
  }
  return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
}
