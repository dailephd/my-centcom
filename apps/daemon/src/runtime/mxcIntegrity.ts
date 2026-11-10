import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';

// Reviewed SW-087 official archives, registry signatures, Node release signature
// and Microsoft native signatures. Never derive a trusted digest from a request.
export const MXC_PINS = Object.freeze({ sdk: '1.0.1', node: '24.21.0',
  tree: 'd27480614e123ad475b8259b378233d6b75bd6200f3252d61c30d9fd8be61213',
  nodeSha256: 'ba4e6d110e8c1592a1ecd390f6b05f3da124b13871a5be62b341a07a853c6c32',
  nativeSha256: 'bd45522f06dc9cc8001dcd5d7320bc2bf303fb08a39bf10f3404bd9a8001812c',
});
export const hash = (b: string | Uint8Array): string => createHash('sha256').update(b).digest('hex');
export function canonical(p: string): string {
  if (!isAbsolute(p) || /[\u0000-\u001f"\r\n]/.test(p) || p.split(/[\\/]/).some(s => s === '..' || s === '.')) throw new Error('MXC_PATH_UNREVIEWED');
  const s = lstatSync(p), r = realpathSync.native(p);
  if (s.isSymbolicLink() || r.toLowerCase() !== normalize(p).toLowerCase()) throw new Error('MXC_PATH_UNREVIEWED');
  return r;
}
export function inside(base: string, p: string): boolean {
  const r = relative(canonical(base), canonical(p)); return r !== '' && r !== '..' && !r.startsWith('..' + sep) && !isAbsolute(r);
}
export function tree(dir: string): { path: string; bytes: number; sha256: string }[] {
  const entries: { path: string; bytes: number; sha256: string }[] = [];
  const walk = (p: string): void => { for (const n of readdirSync(p).sort()) {
    const f = join(p, n), s = lstatSync(f);
    if (s.isSymbolicLink() || (!s.isDirectory() && s.nlink !== 1)) throw new Error('MXC_PATH_UNREVIEWED');
    if (s.isDirectory()) walk(f); else if (s.isFile()) entries.push({ path: relative(dir, f).replaceAll('\\', '/'), bytes: s.size, sha256: hash(readFileSync(f)) });
  } }; walk(dir); return entries;
}
export function verifyMxcRuntime(projectRoot: string): { node: string; sdk: string; fingerprint: string } {
 try {
  const root = canonical(projectRoot), tools = join(root, '.switchyard-dev', 'tools', 'sw087');
  canonical(tools);
  const node = canonical(join(tools, 'node-v24.21.0-win-x64', 'node.exe'));
  if (hash(readFileSync(node)) !== MXC_PINS.nodeSha256) throw new Error('MXC_RUNTIME_INTEGRITY');
  const native = canonical(join(tools, 'sdk', 'package', 'bin', 'x64', 'mxc_ffi.dll'));
  if (hash(readFileSync(native)) !== MXC_PINS.nativeSha256) throw new Error('MXC_PAYLOAD_INTEGRITY');
  const sdk = canonical(join(tools, 'sdk', 'package', 'dist', 'v1', 'index.js'));
  if (hash(JSON.stringify(tree(tools))) !== MXC_PINS.tree) throw new Error('MXC_PAYLOAD_INTEGRITY');
  return { node, sdk, fingerprint: hash(JSON.stringify(MXC_PINS)) };
 } catch (e) { if (e && typeof e === 'object' && 'code' in e && ['ENOENT','ENOTDIR'].includes(String(e.code))) throw new Error('MXC_DEPENDENCY_MISSING'); throw e; }
}
/** Explicit immutable source binding for trusted offline fixture composition.
 * Git internals are never exported to the MXC test policy. */
export function syntheticSourceFingerprint(dir: string): string {
  const entries: { path: string; sha256: string }[] = [];
  const walk = (p: string): void => { for (const n of readdirSync(p).sort()) {
    if (n === '.git') continue;
    const f = join(p, n), s = lstatSync(f);
    if (s.isSymbolicLink() || (!s.isDirectory() && s.nlink !== 1)) throw new Error('MXC_PATH_UNREVIEWED');
    if (s.isDirectory()) walk(f); else entries.push({ path: relative(dir, f).replaceAll('\\', '/'), sha256: hash(readFileSync(f)) });
  } }; walk(canonical(dir)); return hash(JSON.stringify(entries));
}
