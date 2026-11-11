import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';

/**
 * SW-064 test fixture: a REAL ProseMirror editor (prosemirror-state/view/model/commands, dev-only dependencies) with the DOM shape observed on the live
 * chatgpt.com composer (div.ProseMirror[contenteditable][role=textbox][aria-multiline=true], NO id, an empty paragraph carrying data-empty-paragraph while
 * the document is empty). Unlike the earlier static simulator, the document lives in an EditorState: external DOM changes are only accepted when
 * ProseMirror's own observer/input handling turns them into a transaction, and the DOM is always re-rendered FROM the state.
 *
 * Modes (window.mountEditor(host, { mode })):
 *   normal      a plain editor (text, Enter = split block, white-space: pre-wrap like ProseMirror's stylesheet)
 *   reject      the application refuses every document change (dispatchTransaction drops it): a foreign DOM edit snaps back to the state
 *   late-revert accepts a change, then reverts to the previous document 250 ms later (asynchronous reconciliation)
 *   trim        accepts a change, then 80 ms later normalizes the document (strips trailing spaces of every paragraph, tabs -> single space)
 *   nbsp        accepts a change, then 80 ms later turns every run of 2+ spaces into NBSP-containing text (a normalization that changes bytes)
 * Observation: window.editorText() = the EditorState document serialized one line per paragraph; window.__log records submit/keys/clicks.
 */
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const ENTRY = String.raw`
import { EditorState, Plugin } from 'prosemirror-state';
import { EditorView, Decoration, DecorationSet } from 'prosemirror-view';
import { Schema } from 'prosemirror-model';
import { keymap } from 'prosemirror-keymap';
import { baseKeymap, splitBlock } from 'prosemirror-commands';

const schema = new Schema({ nodes: {
  doc: { content: 'paragraph+' },
  paragraph: { content: 'text*', group: 'block', parseDOM: [{ tag: 'p' }], toDOM() { return ['p', 0]; } },
  text: { group: 'inline' },
} });
const emptyDoc = () => schema.node('doc', null, [schema.node('paragraph')]);
const ser = (doc) => { const out = []; doc.forEach((p) => out.push(p.textContent)); return out.join('\n'); };

window.mountEditor = (host, opts) => {
  let mode = (opts && opts.mode) || 'normal';
  const placeholder = new Plugin({
    props: { decorations(state) {
      const d = state.doc;
      if (opts && opts.paragraphPlaceholders) {
        const marks = []; d.forEach((p, pos) => { if (p.content.size === 0 || opts.paragraphPlaceholders === 'all') marks.push(Decoration.node(pos, pos + p.nodeSize, { 'data-empty-paragraph': 'true' })); });
        return DecorationSet.create(d, marks);
      }
      if (d.childCount === 1 && d.firstChild.content.size === 0) {
        return DecorationSet.create(d, [Decoration.node(0, d.firstChild.nodeSize, { class: 'placeholder', 'data-empty-paragraph': 'true', 'data-placeholder': 'Ask anything' })]);
      }
      return null;
    } },
  });
  let view; let revertPending = false; let reverting = false;
  const normalize = (doc) => {
    const lines = [];
    doc.forEach((p) => lines.push(p.textContent));
    const fixed = mode === 'trim' ? lines.map((l) => l.replace(/\t/g, ' ').replace(/ +$/g, ''))
      : lines.map((l) => l.replace(/ {2,}/g, (m) => ' '.repeat(m.length)));
    return schema.node('doc', null, fixed.map((l) => schema.node('paragraph', null, l ? [schema.text(l)] : [])));
  };
  view = new EditorView(host, {
    state: EditorState.create({ schema, doc: emptyDoc(), plugins: [keymap({ Enter: splitBlock }), keymap(baseKeymap), placeholder] }),
    attributes: { role: 'textbox', 'aria-multiline': 'true', 'aria-label': 'Chat with ChatGPT' },
    dispatchTransaction(tr) {
      if (tr.docChanged && mode === 'reject') { view.updateState(view.state); return; } // the application owns the document and refuses the edit
      const before = view.state.doc;
      view.updateState(view.state.apply(tr));
      if (!tr.docChanged) return;
      window.__txCount = (window.__txCount || 0) + 1;
      if (mode === 'late-revert' && !revertPending && !reverting) { revertPending = true; setTimeout(() => { revertPending = false; reverting = true; try { view.dispatch(view.state.tr.replaceWith(0, view.state.doc.content.size, before.content)); } finally { reverting = false; } }, 250); }
      if (mode === 'trim' || mode === 'nbsp') setTimeout(() => {
        const n = normalize(view.state.doc);
        if (!n.eq(view.state.doc)) view.dispatch(view.state.tr.replaceWith(0, view.state.doc.content.size, n.content));
      }, 80);
    },
  });
  host.style.whiteSpace = 'pre-wrap';
  (window.__views = window.__views || []).push(view); window.__view = view;
  window.setMode = (m) => { mode = m; };
  window.editorText = () => ser(view.state.doc);
  window.editorEmpty = () => view.state.doc.childCount === 1 && view.state.doc.firstChild.content.size === 0;
  window.editorSet = (lines) => { view.dispatch(view.state.tr.replaceWith(0, view.state.doc.content.size, schema.node('doc', null, lines.map((l) => schema.node('paragraph', null, l ? [schema.text(l)] : []))).content)); };
  return view;
};
`;

let cached;
export function editorBundle() {
  if (cached) return cached;
  const out = buildSync({ stdin: { contents: ENTRY, resolveDir: root, sourcefile: 'pm-entry.js', loader: 'js' }, bundle: true, write: false, format: 'iife', target: 'es2022', logLevel: 'silent' });
  cached = out.outputFiles[0].text;
  return cached;
}

/** Page markup. `composers` = how many ProseMirror composers (2 = the ambiguous shape); `mode` is applied to each. */
export function editorPageHtml() {
  return `<!doctype html><meta charset="utf-8"><title>real ProseMirror composer fixture</title>
<style>.ProseMirror{white-space:pre-wrap;word-wrap:break-word;min-height:2em;border:1px solid #888;padding:4px}.ProseMirror p{margin:0}</style>
<body><main><form id="form" onsubmit="window.__log.push('submit'); return false"><div id="slot"></div><button id="send" type="button">Send</button></form></main>
<script>
window.__log = []; window.__net = { fetch: 0, xhr: 0, beacon: 0 };
for (const t of ['submit', 'keydown', 'keypress', 'keyup']) document.addEventListener(t, (e) => window.__log.push(t + ':' + (e.key || '')), true);
document.getElementById('send').addEventListener('click', () => window.__log.push('SEND_CLICKED'), true);
const of = window.fetch; window.fetch = function () { window.__net.fetch++; return of.apply(this, arguments); };
const ox = XMLHttpRequest.prototype.send; XMLHttpRequest.prototype.send = function () { window.__net.xhr++; return ox.apply(this, arguments); };
if (navigator.sendBeacon) { const ob = navigator.sendBeacon.bind(navigator); navigator.sendBeacon = function () { window.__net.beacon++; return ob.apply(null, arguments); }; }
</script>`;
}
