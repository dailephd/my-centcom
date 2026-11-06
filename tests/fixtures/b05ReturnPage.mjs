import http from 'node:http';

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
<form id="form" onsubmit="return false"><div id="slot"><textarea id="prompt-textarea" rows="4" cols="60"></textarea></div><button id="send" type="button">Send</button></form>
</main><script>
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
window.composerValue = () => { const el = document.querySelector('[id="prompt-textarea"]'); if (!el) return null; if (el.value !== undefined) return el.value; return Array.from(el.children).map((b) => b.textContent).join('\\n'); };
window.composerHtmlShape = () => { const el = document.querySelector('[id="prompt-textarea"]'); return el ? { children: Array.from(el.children).map((c) => c.tagName), imgs: el.querySelectorAll('img').length, nodes: el.childNodes.length } : null; };
window.typeDraft = (text) => { document.getElementById('prompt-textarea').value = text; };
window.hide = () => { document.getElementById('prompt-textarea').style.display = 'none'; };
window.kind = (k) => {
  const slot = document.getElementById('slot');
  // ProseMirror-LIKE shape only (a block editor with an empty placeholder paragraph). It is NOT the real site's editor.
  const ED = (attrs, inner) => '<div id="prompt-textarea" class="ProseMirror" ' + attrs + ' style="min-height:3em;border:1px solid #888">' + inner + '</div>';
  if (k === 'rich') slot.innerHTML = ED('contenteditable="true"', '<p data-placeholder="Ask anything"><br class="ProseMirror-trailingBreak"></p>');
  else if (k === 'plain') slot.innerHTML = ED('contenteditable="plaintext-only"', '');
  else if (k === 'richdraft') slot.innerHTML = ED('contenteditable="true"', '<p>existing draft</p>');
  else if (k === 'richro') slot.innerHTML = ED('contenteditable="true" aria-readonly="true"', '<p><br></p>');
  else if (k === 'twin') slot.innerHTML = ED('contenteditable="true"', '<p><br></p>') + ED('contenteditable="true"', '<p><br></p>');
  else if (k === 'frame') slot.innerHTML = '<iframe id="fr" srcdoc="&lt;textarea id=&quot;prompt-textarea&quot;&gt;&lt;/textarea&gt;"></iframe>';
  else if (k === 'none') slot.innerHTML = '';
};
window.frameValue = () => { const f = document.getElementById('fr'); return f && f.contentDocument && f.contentDocument.getElementById('prompt-textarea') ? f.contentDocument.getElementById('prompt-textarea').value : null; };
</script></body>`;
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
