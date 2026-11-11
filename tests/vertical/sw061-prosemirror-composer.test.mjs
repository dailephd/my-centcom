import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildSync } from 'esbuild';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { startReturnPageServer } from '../fixtures/b05ReturnPage.mjs';

/**
 * SW-061 (ProseMirror composer): the REAL compiled `insertInPage` (esbuild of apps/extension/src/content/secureInsert.ts) running in project-local
 * headless Chromium against (a) the fixture page whose composer is a ProseMirror SIMULATOR carrying the exact DOM observed on the live chatgpt.com
 * composer (NO id attribute), and (b) optionally REAL ProseMirror (set CENTCOM_PM_BUNDLE to a prosemirror IIFE bundle that exposes window.view and
 * window.pmText; it is not a project dependency, so that part reports itself as skipped when absent).
 *
 * Root cause under test: the former lookup was `[id="prompt-textarea"]` only; the live editor has no id, so zero hits => COMPOSER_UNAVAILABLE.
 * Not proven here: the live site itself. The attended test remains the acceptance gate.
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw061');
process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(root, '.switchyard-dev', 'tools', 'browsers');
const NONCE = 'nonce-sw061';
const TEXT = ['  Return me exactly.  ', '', 'Rules:\t- keep tabs', '```js', 'console.log("héllo — 世界 🚀");', '```', '<img src=x onerror="document.title=\'PWNED\'"> literal markup stays text', 'trailing spaces   ', '', '', 'last'].join('\n');

let pw, browser, srv, base, insertSrc;

async function openPage(kindName) {
  const page = await browser.newPage();
  await page.goto(`${base}/pm`, { waitUntil: 'load' });
  await page.evaluate((k) => window.kind(k), kindName);
  await page.evaluate(({ src, nonce }) => { window.__centcomDocNonce = nonce; window.__ins = (0, eval)(src + ';__ins'); }, { src: insertSrc, nonce: NONCE });
  return page;
}
const insert = (page, text = TEXT, nonce = NONCE) => page.evaluate(({ t, n }) => window.__ins.insertInPage(t, n), { t: text, n: nonce });
const quiet = async (page) => {
  const log = await page.evaluate(() => window.__log);
  for (const bad of ['submit', 'keydown', 'keypress', 'keyup', 'SEND_CLICKED']) assert.equal(log.some((x) => x.startsWith(bad)), false, `nothing submitted or pressed: ${bad}`);
  assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
};

describe('SW-061 ProseMirror composer adapter (real compiled insertInPage, Chromium)', () => {
  before(async () => {
    fs.mkdirSync(path.join(SCRATCH, 'tmp'), { recursive: true });
    const out = buildSync({ entryPoints: [path.join(root, 'apps', 'extension', 'src', 'content', 'secureInsert.ts')], bundle: true, write: false, format: 'iife', globalName: '__ins', target: 'es2022', logLevel: 'silent' });
    insertSrc = out.outputFiles[0].text;
    ({ server: srv, port: base } = await startReturnPageServer());
    base = `http://127.0.0.1:${base}`;
    pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
    const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
    assert.ok(fs.existsSync(exe), 'project-local Chromium must be present (test must not skip)');
    browser = await pw.chromium.launch({ executablePath: exe, headless: false, env: { ...process.env, TEMP: path.join(SCRATCH, 'tmp'), TMP: path.join(SCRATCH, 'tmp') }, args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check'] });
  });
  after(async () => {
    try { await browser?.close(); } catch { /* closed */ }
    try { srv?.close(); srv?.closeAllConnections?.(); } catch { /* closed */ }
  });

  it('ROOT CAUSE: the observed composer has no id, so the former id-only lookup found nothing', async () => {
    const page = await openPage('pm');
    try {
      assert.equal(await page.evaluate(() => document.querySelectorAll('[id="prompt-textarea"]').length), 0, 'the live DOM has no element with id prompt-textarea');
      assert.equal(await page.evaluate(() => document.querySelectorAll('div.ProseMirror[role="textbox"][contenteditable="true"]').length), 1);
      const shape = await page.evaluate(() => { const e = document.querySelector('.ProseMirror'); return { aria: e.getAttribute('aria-label'), md: e.hasAttribute('data-composer-markdown'), p: e.children[0].getAttribute('data-empty-paragraph'), br: e.children[0].children[0].className }; });
      assert.deepEqual(shape, { aria: 'Ask ChatGPT', md: true, p: 'true', br: 'ProseMirror-trailingBreak' });
    } finally { await page.close(); }
  });

  it('inserts multiline, whitespace-exact, Unicode text into the observed ProseMirror composer; the editor MODEL holds it too; nothing submitted', async () => {
    const page = await openPage('pm');
    try {
      const r = await insert(page);
      assert.deepEqual({ ok: r.ok, editor: r.editor, readback: r.readback }, { ok: true, editor: 'PROSEMIRROR', readback: TEXT });
      assert.equal(await page.evaluate(() => window.composerValue()), TEXT, 'DOM blocks joined by LF');
      assert.equal(await page.evaluate(() => window.__pmState()), TEXT, 'the editor model (not only the DOM) holds the exact text');
      assert.equal(await page.evaluate(() => document.querySelector('[data-empty-paragraph="true"]')), null, 'the editor cleared its own empty marker');
      const shape = await page.evaluate(() => window.composerHtmlShape());
      assert.deepEqual(shape, { children: Array(TEXT.split('\n').length).fill('P'), imgs: 0, nodes: TEXT.split('\n').length });
      assert.equal(await page.evaluate(() => document.title), 'ChatGPT-like return fixture /pm', 'literal markup did not execute');
      await quiet(page);
      assert.equal(await page.evaluate(() => document.activeElement === document.querySelector('.ProseMirror')), true, 'SW-064: native editing focuses the composer and leaves the draft focused (visible and editable)');
    } finally { await page.close(); }
  });

  it('an editor that processes the change late (150 ms) is waited for, not mistaken for a failure', async () => {
    const page = await openPage('pmlate');
    try {
      const r = await insert(page);
      assert.equal(r.ok, true); assert.equal(r.editor, 'PROSEMIRROR');
      assert.equal(await page.evaluate(() => window.__pmState()), TEXT);
    } finally { await page.close(); }
  });

  it('single-line and a lone-newline text keep exact fidelity', async () => {
    for (const t of ['x', 'a\nb', '\n', 'é\n\n🚀']) {
      const page = await openPage('pm');
      try {
        const r = await insert(page, t);
        assert.equal(r.ok, true, JSON.stringify(t)); assert.equal(await page.evaluate(() => window.__pmState()), t);
      } finally { await page.close(); }
    }
  });

  it('REFUSALS leave the page untouched: ambiguity, arbitrary contenteditable, hidden, read-only, existing draft, stale document', async () => {
    const cases = [
      ['two ProseMirror composers (ambiguous)', 'pmtwin', TEXT, NONCE, 'COMPOSER_AMBIGUOUS'],
      ['ProseMirror composer plus a legacy id composer (ambiguous)', 'twin', TEXT, NONCE, 'COMPOSER_AMBIGUOUS'],
      ['an arbitrary contenteditable is never a target', 'pmbare', TEXT, NONCE, 'COMPOSER_UNAVAILABLE'],
      ['ProseMirror class without the textbox role is not a target', 'pmnorole', TEXT, NONCE, 'COMPOSER_UNAVAILABLE'],
      ['hidden composer', 'pmhidden', TEXT, NONCE, 'COMPOSER_UNAVAILABLE'],
      ['read-only composer', 'pmreadonly', TEXT, NONCE, 'COMPOSER_UNAVAILABLE'],
      ['no composer at all', 'none', TEXT, NONCE, 'COMPOSER_UNAVAILABLE'],
      ['composer already holds a draft', 'pmdraft', TEXT, NONCE, 'COMPOSER_NOT_EMPTY'],
      ['stale / reloaded document (wrong nonce)', 'pm', TEXT, 'other-nonce', 'DOCUMENT_CHANGED'],
    ];
    for (const [label, kind, text, nonce, code] of cases) {
      const page = await openPage(kind);
      try {
        const before = await page.evaluate(() => { const e = document.querySelector('.ProseMirror, [id="prompt-textarea"]'); return e ? e.outerHTML : null; });
        const r = await insert(page, text, nonce);
        assert.equal(r.ok, false, label); assert.equal(r.code, code, label);
        const after = await page.evaluate(() => { const e = document.querySelector('.ProseMirror, [id="prompt-textarea"]'); return e ? e.outerHTML : null; });
        assert.equal(after, before, `${label}: DOM byte-identical`);
        await quiet(page);
      } finally { await page.close(); }
    }
  });

  it('the diagnostic detail is count-only and carries no page text', async () => {
    const none = await openPage('none');
    const twin = await openPage('pmtwin');
    try {
      assert.equal((await insert(none)).detail, 'CANDIDATES=0');
      assert.equal((await insert(twin)).detail, 'CANDIDATES=2');
    } finally { await none.close(); await twin.close(); }
  });

  it('INSERTION FAILURE is truthful and the prior (empty) editor state is restored: editor rejects the mutation, never notices it, or cannot hold the text exactly', async () => {
    for (const [label, kind] of [['editor reverts foreign DOM', 'pmrevert'], ['editor never notices (marker stays)', 'pmdeaf'], ['editor collapses blank lines (not exact)', 'pmmangle']]) {
      const page = await openPage(kind);
      try {
        const r = await insert(page);
        assert.equal(r.ok, false, label); assert.equal(r.code, 'READBACK_MISMATCH', label); assert.equal(r.restored, true, `${label}: restoration verified`);
        assert.equal(r.readback, undefined, 'no readback is offered for a failed insert');
        assert.equal(await page.evaluate(() => window.composerValue()), '', `${label}: composer empty again`);
        assert.equal(await page.evaluate(() => window.__pmState()), '', `${label}: editor model empty`);
        assert.equal(await page.evaluate(() => document.querySelector('[data-empty-paragraph="true"]') !== null), true, `${label}: empty marker restored`);
        await quiet(page);
      } finally { await page.close(); }
    }
  });

  it('a rollback the editor itself defeats is reported as restored:false, never as success', async () => {
    const page = await openPage('pmjunk');
    try {
      const r = await insert(page);
      assert.equal(r.ok, false); assert.equal(r.code, 'READBACK_MISMATCH'); assert.equal(r.restored, false);
      assert.equal(r.readback, undefined);
    } finally { await page.close(); }
  });

  const PM_BUNDLE = process.env.CENTCOM_PM_BUNDLE;
  it('REAL ProseMirror (optional, CENTCOM_PM_BUNDLE): exact DOM, exact editor state, placeholder cleared, nothing submitted', { skip: PM_BUNDLE && fs.existsSync(PM_BUNDLE) ? false : 'CENTCOM_PM_BUNDLE not set: real ProseMirror is not a project dependency' }, async () => {
    const bundle = fs.readFileSync(PM_BUNDLE, 'utf8');
    const page = await browser.newPage();
    try {
      await page.setContent(`<!doctype html><meta charset=utf-8><body><div id=host></div><script>${bundle}</script></body>`);
      await page.evaluate(({ src, nonce }) => { window.__centcomDocNonce = nonce; window.__ins = (0, eval)(src + ';__ins'); }, { src: insertSrc, nonce: NONCE });
      assert.equal(await page.evaluate(() => document.querySelectorAll('[id="prompt-textarea"]').length), 0);
      const r = await insert(page);
      assert.deepEqual({ ok: r.ok, editor: r.editor, readback: r.readback }, { ok: true, editor: 'PROSEMIRROR', readback: TEXT });
      assert.equal(await page.evaluate(() => window.pmText()), TEXT, 'real ProseMirror state holds the exact text');
      assert.equal(await page.evaluate(() => document.querySelector('[data-empty-paragraph="true"]')), null);
      assert.equal((await page.evaluate(() => window.__log)).some((x) => /^(submit|keydown|SUBMIT_ATTEMPT)/.test(x)), false);
    } finally { await page.close(); }
  });
});
