import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildSync } from 'esbuild';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { editorBundle, editorPageHtml } from '../fixtures/pmRealEditor.mjs';

/**
 * SW-064: the REAL compiled `insertInPage` (esbuild of apps/extension/src/content/secureInsert.ts) against a REAL ProseMirror editor (prosemirror-state /
 * -view / -model, dev-only dependencies) whose document lives in an EditorState and whose DOM is rendered FROM that state. The earlier SW-061 simulator was
 * a static clone that re-read the DOM; this one can accept, reject, normalize or asynchronously revert a change exactly as an application-owned editor can.
 *
 * Live failure being addressed: FAILED READBACK_MISMATCH / DRAFT_RESTORED on chatgpt.com (text visible briefly, then gone). The live editor is not
 * available here, so nothing in this file is real-ChatGPT acceptance; it proves the mechanism against a stateful editor and the failure paths against
 * editors that refuse, normalize or revert.
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw064');
process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(root, '.switchyard-dev', 'tools', 'browsers');
const NONCE = 'nonce-sw064';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const DIAG = /^S=[A-Z]{1,12}( [A-Z]=[A-Z0-9]{1,10}(\.[A-F0-9]{8})?){1,9}$/;

const RICH = ['  Return me exactly.  ', '', 'Rules:\t- keep tabs', '    indented four', ' ', '```js', 'console.log("héllo — 世界 🚀");', '```', '<img src=x onerror="document.title=\'PWNED\'"> literal markup stays text', 'trailing spaces   '].join('\n');

let pw, browser, insertSrc;

async function openPage({ mode = 'normal', composers = 1, draft, paragraphPlaceholders = false } = {}) {
  const page = await browser.newPage();
  await page.setContent(editorPageHtml());
  await page.addScriptTag({ content: editorBundle() });
  await page.evaluate(({ m, n, d, placeholders }) => {
    for (let i = 0; i < n; i += 1) { const h = document.createElement('div'); document.getElementById('slot').appendChild(h); window.mountEditor(h, { mode: m, paragraphPlaceholders: placeholders }); }
    if (d) window.editorSet(d);
  }, { m: mode, n: composers, d: draft, placeholders: paragraphPlaceholders });
  await page.evaluate(({ src, nonce }) => { window.__centcomDocNonce = nonce; window.__ins = (0, eval)(src + ';__ins'); }, { src: insertSrc, nonce: NONCE });
  return page;
}
const insert = (page, text, nonce = NONCE) => page.evaluate(({ t, n }) => window.__ins.insertInPage(t, n), { t: text, n: nonce });
const state = (page) => page.evaluate(() => ({ text: window.editorText(), empty: window.editorEmpty(), marker: document.querySelectorAll('[data-empty-paragraph="true"]').length, dom: Array.from(document.querySelector('.ProseMirror').children).map((p) => p.textContent).join('\n') }));
const quiet = async (page) => {
  const log = await page.evaluate(() => window.__log);
  for (const bad of ['submit', 'keydown', 'keypress', 'keyup', 'SEND_CLICKED']) assert.equal(log.some((x) => x.startsWith(bad)), false, `nothing submitted or pressed: ${bad} in ${JSON.stringify(log)}`);
  assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
};

describe('SW-064 real ProseMirror (stateful EditorState) vs the compiled insertInPage', () => {
  before(async () => {
    fs.mkdirSync(path.join(SCRATCH, 'tmp'), { recursive: true });
    const out = buildSync({ entryPoints: [path.join(root, 'apps', 'extension', 'src', 'content', 'secureInsert.ts')], bundle: true, write: false, format: 'iife', globalName: '__ins', target: 'es2022', logLevel: 'silent' });
    insertSrc = out.outputFiles[0].text;
    pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
    const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
    assert.ok(fs.existsSync(exe), 'project-local Chromium must be present (test must not skip)');
    browser = await pw.chromium.launch({ executablePath: exe, headless: false, env: { ...process.env, TEMP: path.join(SCRATCH, 'tmp'), TMP: path.join(SCRATCH, 'tmp') }, args: ['--headless=new', '--disable-gpu', '--no-first-run'] });
  });
  after(async () => { try { await browser?.close(); } catch { /* closed */ } });

  it('SW096 legitimate blank-paragraph placeholders survive exact multiline insertion', async () => {
    const page = await openPage({ paragraphPlaceholders: true });
    const text = 'first\n\n```text\nsecond\n```\n';
    const r = await insert(page, text);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal((await state(page)).text, text);
    assert.ok((await state(page)).marker > 0, 'empty paragraphs retain legitimate decorations');
    await quiet(page); await page.close();
  });

  it('SW096 a placeholder on nonempty content is still refused even with exact text', async () => {
    const page = await openPage({ paragraphPlaceholders: 'all' });
    const r = await insert(page, 'first\n\nsecond\n');
    assert.equal(r.ok, false); assert.equal(r.code, 'READBACK_MISMATCH');
    assert.equal(r.detail, 'PLACEHOLDER_MISMATCH');
    await quiet(page); await page.close();
  });

  it('the editor is a genuine stateful ProseMirror: the document lives in EditorState and the placeholder marker is state-derived', async () => {
    const page = await openPage();
    const s0 = await state(page);
    assert.deepEqual([s0.empty, s0.marker, s0.text], [true, 1, '']);
    await page.evaluate(() => window.editorSet(['x']));
    const s1 = await state(page);
    assert.deepEqual([s1.empty, s1.marker, s1.dom], [false, 0, 'x']);
    // a foreign DOM edit is only a candidate: the state decides (here the application refuses every change)
    const p2 = await openPage({ mode: 'reject' });
    await p2.evaluate(() => { const p = document.querySelector('.ProseMirror p'); p.replaceChildren(document.createTextNode('foreign')); });
    await sleep(300);
    assert.equal((await state(p2)).dom, '', 'the editor re-rendered its own state over the foreign mutation');
    await page.close(); await p2.close();
  });

  it('baseline (what the old adapter did): direct DOM paragraphs are visible at first, yet an editor with its own state can drop them again', async () => {
    const page = await openPage({ mode: 'late-revert' });
    await page.evaluate(() => { const el = document.querySelector('.ProseMirror'); el.replaceChildren(...['a', 'b'].map((t) => { const p = document.createElement('p'); p.textContent = t; return p; })); });
    await sleep(120);
    assert.equal((await state(page)).dom, 'a\nb', 'temporarily visible (the old check could pass here)');
    await sleep(700);
    assert.deepEqual([(await state(page)).dom, (await state(page)).empty], ['', true], 'the editor state reverted it: visibility alone proves nothing');
    await page.close();
  });

  it('PERSISTS: multi-paragraph rich text (leading/trailing spaces, tabs, blank and whitespace-only lines, Unicode, markup) is exact in the editor STATE and stays', async () => {
    const page = await openPage();
    const r = await insert(page, RICH);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.editor, 'PROSEMIRROR'); assert.equal(r.readback, RICH);
    for (const wait of [0, 200, 500, 1000]) {
      await sleep(wait);
      const s = await state(page);
      assert.equal(s.text, RICH, 'EditorState serialization is exact (no NBSP, no trimming, no collapsed blank lines)');
      assert.equal(s.dom, RICH);
      assert.equal(s.empty, false); assert.equal(s.marker, 0, 'the empty placeholder state is no longer active');
    }
    assert.equal(await page.evaluate(() => document.activeElement === document.querySelector('.ProseMirror')), true, 'the draft stays focused (visible and editable)');
    assert.equal(await page.evaluate(() => document.title), 'real ProseMirror composer fixture', 'markup stayed literal text');
    await page.evaluate(() => document.execCommand('insertText', false, '!'));
    assert.equal((await state(page)).text, RICH + '!', 'still editable afterwards');
    await quiet(page);
    await page.close();
  });

  it('exact for the edge shapes: one line, blank-only, leading/trailing newlines, a single space, long text', async () => {
    for (const t of ['single', '\n\n', 'a\n', '\na', ' ', '  ', 'x'.repeat(20000), 'a\n\n\n\nb', '\t', '😀🇨🇭 é']) {
      const page = await openPage();
      const r = await insert(page, t);
      assert.equal(r.ok, true, `${JSON.stringify(t.slice(0, 20))} ${JSON.stringify(r)}`);
      assert.equal((await state(page)).text, t, JSON.stringify(t.slice(0, 20)));
      await quiet(page); await page.close();
    }
  });

  it('REJECTING editor: READBACK_MISMATCH is reported (never success), the empty draft is restored and stays restored, diagnostics hold no text', async () => {
    const page = await openPage({ mode: 'reject' });
    const secret = 'PRIVATE-MARKER-4242 do not log';
    const r = await insert(page, secret + '\nsecond');
    assert.deepEqual([r.ok, r.code, r.restored], [false, 'READBACK_MISMATCH', true], JSON.stringify(r));
    assert.match(r.diag, DIAG); assert.doesNotMatch(JSON.stringify(r), /PRIVATE|second/);
    assert.match(r.diag, /^S=(SETTLE|EXEC) E=\d+ O=\d+ F=\d+ X=[A-Z]+ C=[A-Z]+ D=[A-F0-9]{8}\.[A-F0-9]{8} P=1 R=1$/);
    await sleep(500);
    const s = await state(page); assert.deepEqual([s.text, s.empty, s.marker], ['', true, 1]);
    await quiet(page); await page.close();
  });

  it('ASYNCHRONOUS reconciliation: an editor that reverts 250 ms later is caught (stage STABLE) and rolled back; the old 60 ms settle would have passed it', async () => {
    const page = await openPage({ mode: 'late-revert' });
    const r = await insert(page, 'will be reverted\nsecond line');
    assert.deepEqual([r.ok, r.code, r.restored], [false, 'READBACK_MISMATCH', true], JSON.stringify(r));
    assert.match(r.diag, /^S=STABLE /);
    await sleep(600);
    assert.deepEqual([(await state(page)).text, (await state(page)).empty], ['', true]);
    await quiet(page); await page.close();
  });

  it('NORMALIZING editors that change bytes are never accepted: trailing-space/tab trimming and NBSP conversion report the first mismatch and its character category', async () => {
    const trim = await openPage({ mode: 'trim' });
    const a = await insert(trim, 'ab\tc   ');
    assert.deepEqual([a.ok, a.code, a.restored], [false, 'READBACK_MISMATCH', true], JSON.stringify(a));
    assert.match(a.diag, /F=2 X=TAB C=SPACE/); assert.match(a.diag, DIAG);
    const nb = await openPage({ mode: 'nbsp' });
    const b = await insert(nb, 'two  spaces');
    assert.deepEqual([b.ok, b.code, b.restored], [false, 'READBACK_MISMATCH', true], JSON.stringify(b));
    assert.match(b.diag, /F=3 X=SPACE C=NBSP/);
    // text without the offending shapes passes through the same editors unchanged
    const ok1 = await insert(await openPage({ mode: 'trim' }), 'plain text\nsecond');
    assert.equal(ok1.ok, true, JSON.stringify(ok1));
    await trim.close(); await nb.close();
  });

  it('DUPLICATE composers: COMPOSER_AMBIGUOUS, and neither editor is touched or focused', async () => {
    const page = await openPage({ composers: 2 });
    const r = await insert(page, 'nope');
    assert.deepEqual([r.ok, r.code, r.detail], [false, 'COMPOSER_AMBIGUOUS', 'CANDIDATES=2']);
    assert.deepEqual(await page.evaluate(() => window.__views.map((v) => v.state.doc.textContent)), ['', '']);
    assert.equal(await page.evaluate(() => document.activeElement === document.body), true);
    await quiet(page); await page.close();
  });

  it('a non-empty draft is never touched; the wrong document nonce changes nothing', async () => {
    const page = await openPage({ draft: ['my existing', 'draft'] });
    const r = await insert(page, 'overwrite?');
    assert.deepEqual([r.ok, r.code], [false, 'COMPOSER_NOT_EMPTY']);
    assert.equal((await state(page)).text, 'my existing\ndraft');
    const p2 = await openPage();
    assert.deepEqual([(await insert(p2, 'x', 'other-nonce')).code], ['DOCUMENT_CHANGED']);
    assert.equal((await state(p2)).empty, true);
    await page.close(); await p2.close();
  });

  it('REPEATED attempts: a failed attempt leaves the editor reusable (a retry succeeds once the editor accepts); a second insert after success is refused and changes nothing', async () => {
    const page = await openPage({ mode: 'reject' });
    const f = await insert(page, 'retry me\nplease');
    assert.deepEqual([f.ok, f.restored], [false, true]);
    await page.evaluate(() => window.setMode('normal'));
    const ok = await insert(page, 'retry me\nplease');
    assert.equal(ok.ok, true, JSON.stringify(ok));
    const again = await insert(page, 'retry me\nplease');
    assert.deepEqual([again.ok, again.code], [false, 'COMPOSER_NOT_EMPTY']);
    assert.equal((await state(page)).text, 'retry me\nplease', 'exactly one copy');
    await quiet(page); await page.close();
  });

  it('only the original composer in the original document is edited: another page with its own editor is untouched', async () => {
    const a = await openPage(); const b = await openPage();
    assert.equal((await insert(a, 'only here')).ok, true);
    assert.deepEqual([(await state(b)).text, (await state(b)).empty], ['', true]);
    await a.close(); await b.close();
  });
});
