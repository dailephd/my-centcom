import http from 'node:http';
import { editorBundle } from './pmRealEditor.mjs';

/**
 * SW-058 SYNTHETIC ChatGPT-LIKE page for the B05 return probe. It is NOT chatgpt.com and proves nothing about the real site's editor. It offers:
 *  - a selectable rendered "assistant message" (<pre id="lit">) whose text is chosen by the test;
 *  - ONE supported composer, <textarea id="prompt-textarea">, plus a Send button inside a form;
 *  - helpers the probe drives through page.evaluate: pick(id), clearPick(), kind('textarea'|'rich'|'frame'|'none'), hide(), typeDraft(text);
 *  - an event log (window.__log) that records every submit, keydown, keypress, click on Send and every input event, and counts fetch/XHR/sendBeacon calls,
 *    so a test can show that nothing was submitted and nothing was sent anywhere.
 * The server records every request (method + url) so the probe can show the page made no POST to anywhere.
 */

export const RETURN_PAGE_TEXT = [
  '  Return me exactly.  ',
  '',
  'Rules:\t- keep tabs',
  '```js',
  'console.log("héllo — 世界 🚀");',
  '```',
  '<img src=x onerror="document.title=\'PWNED\'"> literal markup stays text',
  'trailing spaces   ',
].join('\n');
export const CRLF_PAGE_TEXT = 'first line\r\nsecond line\r\n';

export function returnPageHtml(variant) {
  return `<!doctype html><meta charset="utf-8"><title>ChatGPT-like return fixture ${variant}</title>
<body><main>
<article id="msg"><pre id="lit"></pre></article>
<article id="crlfmsg"><pre id="crlf"></pre></article>
<button id="copybtn" type="button" aria-label="Copy">Copy</button><button id="copyhtml" type="button">Copy HTML only</button>
<form id="form" onsubmit="return false"><div id="slot"><textarea id="prompt-textarea" rows="4" cols="60"></textarea></div><button id="send" type="button">Send</button></form>
</main><script>
// SW-065: a ChatGPT-LIKE message Copy button. Like the real one it writes the message's Markdown source (window.__copyMarkdown, set by the test) as plain
// text through the async clipboard API on a click. #copyhtml writes ONLY an HTML flavor (no text/plain), for the refusal path.
document.getElementById('copybtn').addEventListener('click', () => { window.__copied = navigator.clipboard.writeText(window.__copyMarkdown || '').then(() => 'OK', (e) => 'ERR ' + e.name); });
document.getElementById('copyhtml').addEventListener('click', () => { window.__copied = navigator.clipboard.write([new ClipboardItem({ 'text/html': new Blob(['<b>bold only</b>'], { type: 'text/html' }) })]).then(() => 'OK', (e) => 'ERR ' + e.name); });
document.getElementById('lit').textContent = ${JSON.stringify(RETURN_PAGE_TEXT)};
document.getElementById('crlf').textContent = ${JSON.stringify(CRLF_PAGE_TEXT)};
window.__log = [];
window.__net = { fetch: 0, xhr: 0, beacon: 0 };
for (const t of ['submit', 'keydown', 'keypress', 'keyup', 'input', 'change']) document.addEventListener(t, (e) => window.__log.push(t + ':' + (e.key || '') + ':' + (e.target && e.target.id || '')), true);
document.getElementById('send').addEventListener('click', () => window.__log.push('SEND_CLICKED'), true);
const of = window.fetch; window.fetch = function () { window.__net.fetch++; return of.apply(this, arguments); };
const ox = XMLHttpRequest.prototype.send; XMLHttpRequest.prototype.send = function () { window.__net.xhr++; return ox.apply(this, arguments); };
if (navigator.sendBeacon) { const ob = navigator.sendBeacon.bind(navigator); navigator.sendBeacon = function () { window.__net.beacon++; return ob.apply(null, arguments); }; }
window.pick = (id) => { const s = getSelection(); s.removeAllRanges(); const r = document.createRange(); r.selectNodeContents(document.getElementById(id)); s.addRange(r); };
window.clearPick = () => getSelection().removeAllRanges();
const COMPOSER_SEL = '[id="prompt-textarea"], div.ProseMirror[role="textbox"]';
window.composerValue = () => { const el = document.querySelector(COMPOSER_SEL); if (!el) return null; if (el.value !== undefined) return el.value; return Array.from(el.children).map((b) => b.textContent).join('\\n'); };
window.composerHtmlShape = () => { const el = document.querySelector(COMPOSER_SEL); return el ? { children: Array.from(el.children).map((c) => c.tagName), imgs: el.querySelectorAll('img').length, nodes: el.childNodes.length } : null; };
// SW-061 ProseMirror SIMULATOR. The attributes and the empty paragraph are copied from the DOM observed on the real chatgpt.com composer in Chrome (no id).
// A tiny model (array of lines) stands in for the editor state: a MutationObserver re-reads the DOM into the model and re-renders it, which is what
// ProseMirror's DOM observer does with a foreign mutation. The empty-placeholder marker (data-empty-paragraph) exists only while the model is one empty line.
// modes: accept | late (accepts after 150 ms) | revert (rejects foreign DOM and re-renders its own state) | deaf (never notices) | mangle (accepts but
// collapses blank lines, so the editor cannot hold the text exactly) | junk (replaces ANY foreign change with other content, so a rollback cannot succeed).
window.pmSim = (el, mode) => {
  let model = [''];
  // SW-064: like a real editor view, keep the caret where it was across a re-render (the simulator used to drop it, which a real ProseMirror never does)
  const saveCaret = () => { const sel = getSelection(); if (!sel.rangeCount || !el.contains(sel.anchorNode)) return null; let b = sel.anchorNode; while (b && b.parentNode !== el) b = b.parentNode; if (!b) return null; return { idx: Array.from(el.children).indexOf(b), off: sel.anchorNode.nodeType === 3 ? sel.anchorOffset : (sel.anchorOffset > 0 ? (b.textContent || '').length : 0) }; };
  const restoreCaret = (c) => { if (!c) return; const p = el.children[Math.min(c.idx, el.children.length - 1)]; if (!p) return; const sel = getSelection(); const r = document.createRange(); const t = p.firstChild; if (t && t.nodeType === 3) r.setStart(t, Math.min(c.off, t.length)); else r.setStart(p, 0); r.collapse(true); sel.removeAllRanges(); sel.addRange(r); };
  const render = () => {
    const caret = saveCaret();
    const ps = model.map((line, i) => {
      const p = document.createElement('p');
      if (model.length === 1 && line === '') { p.setAttribute('data-empty-paragraph', 'true'); p.setAttribute('data-placeholder', 'Ask ChatGPT'); p.className = 'placeholder before:composer-placeholder'; }
      if (line === '') { const br = document.createElement('br'); br.className = 'ProseMirror-trailingBreak'; p.appendChild(br); } else p.appendChild(document.createTextNode(line));
      return p;
    });
    obs.disconnect(); el.replaceChildren(...ps); obs.observe(el, { childList: true, subtree: true, characterData: true }); restoreCaret(caret);
  };
  const onMut = () => {
    if (mode === 'deaf') return;
    const apply = () => {
      if (mode === 'revert') { render(); return; }
      if (mode === 'junk') { model = ['JUNK']; render(); return; }
      let lines = Array.from(el.children).map((c) => c.textContent);
      if (mode === 'mangle') lines = lines.filter((l, i) => l !== '' || i === 0);
      model = lines.length ? lines : [''];
      render();
    };
    if (mode === 'late') setTimeout(apply, 150); else apply();
  };
  const obs = new MutationObserver(onMut);
  window.__pmState = () => model.join('\\n');
  window.__pmSetModel = (lines) => { model = lines; render(); };
  render();
};
window.typeDraft = (text) => { document.getElementById('prompt-textarea').value = text; };
window.hide = () => { document.getElementById('prompt-textarea').style.display = 'none'; };
window.kind = (k) => {
  const slot = document.getElementById('slot');
  // ProseMirror-LIKE shape only (a block editor with an empty placeholder paragraph). It is NOT the real site's editor.
  const ED = (attrs, inner) => '<div id="prompt-textarea" class="ProseMirror" ' + attrs + ' style="min-height:3em;border:1px solid #888;white-space:pre-wrap">' + inner + '</div>';
  const PM = (extra) => '<div contenteditable="true" aria-multiline="true" dir="auto" role="textbox" spellcheck="true" tabindex="0" translate="no" class="ProseMirror" data-composer-markdown="" aria-label="Ask ChatGPT" data-virtualkeyboard="true" style="min-height:3em;border:1px solid #888;white-space:pre-wrap"' + (extra || '') + '></div>';
  const pm = (mode, extra) => { slot.innerHTML = PM(extra); window.pmSim(slot.firstElementChild, mode); };
  if (k === 'realpm') { slot.innerHTML = ''; const h = document.createElement('div'); slot.appendChild(h); window.mountEditor(h, { mode: 'normal' }); } // SW-064: REAL ProseMirror (EditorState), page /realpm only
  else if (k === 'pm') pm('accept');
  else if (k === 'pmlate') pm('late');
  else if (k === 'pmrevert') pm('revert');
  else if (k === 'pmdeaf') pm('deaf');
  else if (k === 'pmjunk') pm('junk');
  else if (k === 'pmmangle') pm('mangle');
  else if (k === 'pmdraft') { pm('accept'); window.__pmSetModel(['existing draft']); }
  else if (k === 'pmhidden') { pm('accept'); slot.firstElementChild.style.display = 'none'; }
  else if (k === 'pmreadonly') pm('accept', ' aria-readonly="true"');
  else if (k === 'pmtwin') { slot.innerHTML = PM() + PM(); window.pmSim(slot.children[0], 'accept'); window.pmSim(slot.children[1], 'accept'); }
  else if (k === 'pmbare') slot.innerHTML = '<div contenteditable="true" class="notes" style="min-height:3em;border:1px solid #888;white-space:pre-wrap"><p><br></p></div>';
  else if (k === 'pmnorole') slot.innerHTML = '<div contenteditable="true" class="ProseMirror" style="min-height:3em;border:1px solid #888;white-space:pre-wrap"><p><br></p></div>';
  else if (k === 'rich') slot.innerHTML = ED('contenteditable="true"', '<p data-placeholder="Ask anything"><br class="ProseMirror-trailingBreak"></p>');
  else if (k === 'plain') slot.innerHTML = ED('contenteditable="plaintext-only"', '');
  else if (k === 'richdraft') slot.innerHTML = ED('contenteditable="true"', '<p>existing draft</p>');
  else if (k === 'richro') slot.innerHTML = ED('contenteditable="true" aria-readonly="true"', '<p><br></p>');
  else if (k === 'twin') slot.innerHTML = ED('contenteditable="true"', '<p><br></p>') + ED('contenteditable="true"', '<p><br></p>');
  else if (k === 'frame') slot.innerHTML = '<iframe id="fr" srcdoc="&lt;textarea id=&quot;prompt-textarea&quot;&gt;&lt;/textarea&gt;"></iframe>';
  else if (k === 'none') slot.innerHTML = '';
};
window.frameValue = () => { const f = document.getElementById('fr'); return f && f.contentDocument && f.contentDocument.getElementById('prompt-textarea') ? f.contentDocument.getElementById('prompt-textarea').value : null; };
</script>${variant === '/realpm' ? '<script>' + editorBundle().split('</script').join('<\/script') + '</script>' : ''}</body>`;
}

/** Starts a local page server; resolves { server, port, requests }. `requests` records [method, url] of everything the browser asked for. */
export function startReturnPageServer() {
  const requests = [];
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      requests.push([req.method, req.url]);
      if (req.url === '/favicon.ico') { res.writeHead(204); res.end(); return; }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(returnPageHtml(req.url));
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, requests }));
  });
}
