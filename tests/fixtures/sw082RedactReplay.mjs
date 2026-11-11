import fs from 'node:fs';
import path from 'node:path';
const root = process.cwd();
const base = path.join(root, '.switchyard-dev/cache/sw082');
const candidates = fs.readdirSync(base, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => path.join(base, e.name, 'wire.json')).filter(fs.existsSync).sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
const original = JSON.parse(fs.readFileSync(candidates[0], 'utf8'));
const ids = new Map();
const heads = new Map();
function scrub(x) {
  if (Array.isArray(x)) return x.map(scrub);
  if (x && typeof x === 'object') {
    if ((x.role === 'system' || x.role === 'developer') && Array.isArray(x.content)) return { ...x, content: x.content.map((c) => ({ ...c, ...(typeof c.text === 'string' ? { text: '[CONTROLLED_INSTRUCTIONS]' } : {}) })) };
    return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, k === 'instructions' && typeof v === 'string' ? '[CONTROLLED_INSTRUCTIONS]' : scrub(v)]));
  }
  if (typeof x !== 'string') return x;
  if (/^[\[{]/.test(x)) { try { return JSON.stringify(scrub(JSON.parse(x))); } catch {} }
  let s = x.replace(/[A-Z]:[\\/]Users[\\/][^\\/\s"<>]+/gi, 'C:/Users/fixture')
    .replace(/\.switchyard-dev[\\/]cache[\\/]sw082[\\/][a-f0-9]{12}/gi, '.switchyard-dev/cache/sw082/fixture')
    .replace(/sw082-[a-f0-9]{12}/g, 'sw082-fixture')
    .replace(/execution[\\/][a-f0-9]{24}/g, 'execution/fixture-runtime')
    .replace(/\b[a-f0-9]{40}\b/g, (head) => { if (!heads.has(head)) heads.set(head, String(heads.size + 1).padStart(40, '0')); return heads.get(head); });
  s = s.replace(/\b(?:cap|prop|run|view|cgrant|grant|prin|cres)\.[A-Za-z0-9_.-]+/g, (id) => {
    if (!ids.has(id)) ids.set(id, id.split('.')[0] + '.fixture' + String(ids.size + 1).padStart(24, '0'));
    return ids.get(id);
  });
  return s.replace(/\b20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z\b/g, '2026-01-01T00:00:00.000Z');
}
const fixture = { schema: 'my-centcom.codex-proposal-replay/1', provenance: 'Real pinned Codex 0.167.0, restricted identity, scripted endpoint; zero inference', ...scrub(original) };
fs.writeFileSync(path.join(root, 'tests/fixtures/sw082-codex-proposal-replay.json'), JSON.stringify(fixture, null, 2) + '\n');
console.log('Recorded', fixture.requests.length, 'requests; tool definitions', fixture.inventory.length);
