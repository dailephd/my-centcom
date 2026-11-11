/**
 * Composer insertion (C01), B05 + SW-060 editor adapter + SW-061 ProseMirror adapter + SW-064 native-editing mechanism. This function is NOT a content
 * script and is never declared in the manifest: the secure worker passes it to chrome.scripting.executeScript as `func` (ISOLATED world, one tab, main
 * frame only), so Chrome serialises it. It must therefore stay fully self-contained: no imports, no module-level references, no chrome.* API.
 *
 * Contract. It writes `text` into the page's single supported composer as a DRAFT and nothing else:
 *  - top-level document only, and only the document the worker captured from (the per-document nonce kept in the isolated world by the capture
 *    function must equal `expectedNonce`; a reloaded or replaced document has none);
 *  - exactly ONE candidate composer. A candidate is either an element with id "prompt-textarea" (the legacy shape) or a ProseMirror editor: a DIV with
 *    class "ProseMirror", role "textbox", aria-multiline "true" and contenteditable "true"/"". The real chatgpt.com composer is the latter and carries NO
 *    id. Any other contenteditable is never a candidate. Zero candidates (COMPOSER_UNAVAILABLE), several (COMPOSER_AMBIGUOUS), or one that is hidden,
 *    disabled or read-only are refused and nothing is changed. Editors:
 *      TEXTAREA        a <textarea>: the value property is set;
 *      PROSEMIRROR     the validated ProseMirror editor, and
 *      CONTENTEDITABLE any other id "prompt-textarea" contenteditable block editor, both edited through the BROWSER'S NATIVE EDITING COMMANDS
 *                      (SW-064): the composer is focused, a caret is placed in its first block, then document.execCommand('insertText') writes each line
 *                      and document.execCommand('insertParagraph') separates lines. These are real user-level edits (beforeinput/input events, selection
 *                      and DOM mutation produced by the browser itself), which the editor's own input handling turns into a transaction. The former
 *                      mechanism (replacing the editor's paragraphs with foreign DOM nodes) only worked if the editor happened to adopt a foreign
 *                      mutation, and a live editor that did not adopt it showed the text briefly and then dropped it. No HTML is parsed (literal text
 *                      only), no clipboard, no synthetic paste or key event;
 *    A non-empty draft is never touched;
 *  - it never presses Enter or any key, never clicks, never submits a form, never reads or writes the clipboard. It DOES focus the composer (needed for
 *    native editing) and leaves it focused so the draft stays visible and editable;
 *  - success needs ALL of: the exact text in every block, the expected block shape, no placeholder marker on nonempty content, and that exact state
 *    held across repeated reads for a stable window (an editor that reverts or normalizes the change asynchronously is caught). Contenteditable failure is ROLLED
 *    BACK to the original empty state (select-all + native delete) and the result says truthfully whether the original state really came back
 *    (`restored`). Focus loss or trusted concurrent input prevents rollback, preserving user edits. Textarea failures also preserve observed bytes.
 *    INSERTED is only ever reported for exact LF text (including spaces, tabs, Unicode and trailing newlines), stable for 600ms.
 *    CR text is refused, never silently normalized. READBACK_MISMATCH is never downgraded. This bounded observation is not a promise against later edits.
 * The result carries a fixed code only, a fixed-vocabulary count-only `detail`, and (failures after the page was touched) a privacy-preserving `diag`
 * string made only of stage, byte lengths, a short non-reversible checksum of each side, the first mismatch offset and character CATEGORIES. Never text.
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
  /** Privacy-preserving mismatch diagnostics, e.g. "S=SETTLE E=21 O=0 F=0 X=SPACE C=END D=1A2B3C4D.811C9DC5 P=1 R=1". Never page text. */
  diag?: string;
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
    // Textarea cannot represent CR faithfully. No trimming, Unicode or whitespace
    // normalization is permitted: compare LF text exactly, including the final LF.
    if (text.includes('\r')) return { ok: false, code: 'COMPOSER_UNSUPPORTED', detail: 'CARRIAGE_RETURN' };
    el.focus({ preventScroll: true });
    if (document.activeElement !== el) return { ok: false, code: 'COMPOSER_UNAVAILABLE' };
    setter.call(el, text);
    fire();
    const started = Date.now();
    let stable = true;
    while (Date.now() - started < 600) {
      await sleep(40);
      if (!el.isConnected || document.activeElement !== el || el.value !== text) { stable = false; break; }
    }
    if (!stable) {
      // A framework or a person may have changed the draft during the wait. Do
      // not erase their bytes or steal focus to perform a speculative rollback.
      return { ok: false, code: 'READBACK_MISMATCH', restored: el.isConnected && el.value === '' };
    }
    return { ok: true, readback: el.value, editor: 'TEXTAREA' };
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
    if (text.indexOf('\r') >= 0) return { ok: false, code: 'COMPOSER_UNSUPPORTED', detail: 'CARRIAGE_RETURN' };
    const marker = '[data-empty-paragraph="true"]';
    const hadMarker = el.querySelector(marker) !== null;
    const lines = text.split('\n');

    // ---- privacy-preserving diagnostics: lengths, short checksums, first mismatch offset and character categories only ----
    const h32 = (s: string): string => {
      let h = 0x811c9dc5;
      for (let i = 0; i < s.length; i += 1) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
      return h.toString(16).toUpperCase().padStart(8, '0');
    };
    const cat = (c: string | undefined): string => {
      if (c === undefined) return 'END';
      if (c === ' ') return 'SPACE';
      if (c === ' ') return 'NBSP';
      if (c === '\t') return 'TAB';
      if (c === '\n') return 'NEWLINE';
      if (/\s/.test(c)) return 'OTHERWS';
      if (/[A-Za-z]/.test(c)) return 'LETTER';
      if (/[0-9]/.test(c)) return 'DIGIT';
      return c.charCodeAt(0) > 0x7f ? 'NONASCII' : 'PUNCT';
    };
    const nbytes = (s: string): number => new TextEncoder().encode(s).length;
    const diagOf = (stage: string, observed: string, rolledBack: boolean | undefined): string => {
      let off = 0;
      while (off < text.length && off < observed.length && text[off] === observed[off]) off += 1;
      const ph = el.isConnected && el.querySelector(marker) !== null ? 1 : 0;
      const parts = [`S=${stage}`, `E=${nbytes(text)}`, `O=${nbytes(observed)}`, `F=${off}`, `X=${cat(text[off])}`, `C=${cat(observed[off])}`, `D=${h32(text)}.${h32(observed)}`, `P=${ph}`];
      if (rolledBack !== undefined) parts.push(`R=${rolledBack ? 1 : 0}`);
      return parts.join(' ').slice(0, 100);
    };

    const read = (): { dom: string; shapeOk: boolean } => {
      const blocks = Array.from(el.children);
      return {
        dom: blocks.map((b) => b.textContent ?? '').join('\n'),
        shapeOk: blocks.length === lines.length && el.childNodes.length === blocks.length && blocks.every((b) => Array.from(b.children).every((c) => c.tagName === 'BR')),
      };
    };
    // Empty paragraphs may legitimately retain their placeholder decoration in
    // a nonempty document. A marker on nonempty content remains inconsistent.
    const exact = (): boolean => {
      if (!el.isConnected) return false;
      const r = read();
      return r.dom === text && r.shapeOk && Array.from(el.querySelectorAll(marker)).every((p) => p.textContent === '');
    };
    const selectIn = (node: Node, whole: boolean): void => {
      const sel = window.getSelection();
      if (!sel) return;
      const range = document.createRange();
      if (whole) range.selectNodeContents(node); else { range.setStart(node, 0); range.collapse(true); }
      sel.removeAllRanges();
      sel.addRange(range);
    };

    // ---- native editing: focus, caret in the first block, one insertText per line and one insertParagraph between lines ----
    el.focus({ preventScroll: true });
    if (document.activeElement !== el) return { ok: false, code: 'COMPOSER_UNAVAILABLE', detail: 'CANDIDATE_NOT_FOCUSABLE' };
    selectIn(el.firstElementChild ?? el, false);
    let execOk = true;
    for (let i = 0; i < lines.length && execOk; i += 1) {
      if (i > 0) execOk = document.execCommand('insertParagraph');
      if (execOk && lines[i].length > 0) execOk = document.execCommand('insertText', false, lines[i]);
    }

    // ---- prove persistence: the exact state must appear AND stay for a stable window; an editor that reverts or normalizes later is caught ----
    const STABLE_MS = 600; const DEADLINE_MS = 3000;
    let userEdited = false;
    const onEdit = (event: Event): void => { if (event.isTrusted) userEdited = true; };
    el.addEventListener('beforeinput', onEdit);
    const t0 = Date.now();
    let exactSince = -1; let stage = execOk ? 'SETTLE' : 'EXEC'; let ok = false;
    while (execOk && Date.now() - t0 < DEADLINE_MS) {
      await sleep(40);
      if (userEdited) { stage = 'USER'; break; }
      if (!el.isConnected) { stage = 'DETACHED'; break; }
      if (document.activeElement !== el) { stage = 'FOCUS'; break; }
      if (exact()) {
        if (exactSince < 0) exactSince = Date.now();
        if (Date.now() - exactSince >= STABLE_MS) { ok = true; break; }
      } else if (exactSince >= 0) { stage = 'STABLE'; break; } // was exact, then the editor changed it
    }
    el.removeEventListener('beforeinput', onEdit);
    if (ok) return { ok: true, readback: read().dom, editor: isPm ? 'PROSEMIRROR' : 'CONTENTEDITABLE' };

    // ---- not exactly held: restore the original empty state through the same native path and verify it truly came back ----
    const observation = el.isConnected ? read() : { dom: '', shapeOk: false };
    const observed = observation.dom;
    let restored = false;
    if (!userEdited && el.isConnected && document.activeElement === el) {
      el.focus({ preventScroll: true });
      selectIn(el, true);
      document.execCommand('delete');
      for (let i = 0; i < 10 && !restored; i += 1) {
        await sleep(i === 0 ? 0 : 40);
        restored = el.isConnected && emptyShape() && (!hadMarker || el.querySelector(marker) !== null);
      }
      if (restored) { // an editor may re-adopt text late: the original state must also STAY back
        await sleep(300);
        restored = el.isConnected && emptyShape() && (!hadMarker || el.querySelector(marker) !== null);
      }
    }
    return { ok: false, code: 'READBACK_MISMATCH', restored, diag: diagOf(stage, observed, restored),
      ...((stage === 'SETTLE' || stage === 'STABLE') && observed === text ? { detail: observation.shapeOk ? 'PLACEHOLDER_MISMATCH' : 'BLOCK_SHAPE_MISMATCH' } : {}) };
  }
  return { ok: false, code: 'COMPOSER_UNSUPPORTED' };
}
