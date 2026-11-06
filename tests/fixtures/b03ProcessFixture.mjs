import { writeFileSync, readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { dirname, join, resolve, sep, basename, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * SW-041 TEST-ONLY process payload for the B03-A bounded process host. It is started ONLY by tests, through the
 * host, as: <node> <this file> <mode> ...
 *
 * It accepts a small fixed grammar and nothing else: no code or command strings, no arbitrary output paths and no
 * unknown modes (exit 64). The two writing modes may create exactly one fixed file name, with an exclusive create,
 * strictly inside the SW-044 scratch tree (SW-044 moved the scratch root from sw041); they exist to document that an
 * unsandboxed child CAN write outside its cwd (a control, not a feature). Every long-running mode exits on its own so a host defect cannot leak a process.
 *
 *   echo <exit 0..9> <plain|keys|unicode|argv|cwd> [extra...]
 *   sleep [ms 1..60000]            prints PID <pid> first, then waits
 *   flood <stdout|stderr>          writes multi-byte text until the host stops it (self-exits after 20 s)
 *   write-owned <abs path ...\owned.txt>
 *   attempt-escape <abs path ...\sibling-write.txt>
 */

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw044');

// SW-050 restricted-identity modes. Every path must lie inside an SW-050 scratch tree: this file's own location when it is a scratch
// copy (the restricted token cannot read the project directory), otherwise the repository's sw050 scratch directory.
const HERE = dirname(fileURLToPath(import.meta.url));
const S050 = (() => { const m = /^(.*[\\/]\.switchyard-dev[\\/]cache[\\/]sw050)([\\/]|$)/i.exec(HERE); return m ? m[1] : join(ROOT, '.switchyard-dev', 'cache', 'sw050'); })();
const in050 = (p) => typeof p === 'string' && p.length <= 512 && isAbsolute(p) && !/[\u0000-\u001f]/.test(p) && !p.split(/[\\/]+/).includes('..') && resolve(p).toLowerCase().startsWith((S050 + sep).toLowerCase());
const dir050 = (p) => { if (!in050(p)) usage('outside-sw050'); return resolve(p); };
const attempt = (op, fn) => { try { return { op, ok: true, detail: fn() }; } catch (e) { return { op, ok: false, code: e && e.code, errno: e && e.errno }; } };

const usage = (msg) => { process.stderr.write(`FIXTURE_REJECTED ${msg}\n`); process.exit(64); };

function ownedTarget(arg, fileName) {
  if (typeof arg !== 'string' || arg.length === 0 || arg.length > 512 || /[\u0000-\u001f]/.test(arg)) usage('path');
  if (!isAbsolute(arg)) usage('relative');
  const p = resolve(arg);
  if (basename(p) !== fileName) usage('name');
  if (!p.toLowerCase().startsWith((SCRATCH + sep).toLowerCase())) usage('outside-scratch');
  if (p.split(sep).includes('..')) usage('traversal');
  return p;
}

const [mode, ...rest] = process.argv.slice(2);

switch (mode) {
  case 'echo': {
    const [codeText, what, ...extra] = rest;
    if (!/^[0-9]$/.test(codeText ?? '')) usage('exit-code');
    if (what === 'plain') {
      process.stdout.write('ECHO_OUT\n');
      process.stderr.write('ECHO_ERR\n');
    } else if (what === 'keys') {
      process.stdout.write(JSON.stringify(Object.keys(process.env).map((k) => k.toUpperCase()).sort()) + '\n');
    } else if (what === 'unicode') {
      process.stdout.write('héllo € 😀\n');
    } else if (what === 'argv') {
      process.stdout.write(JSON.stringify(extra) + '\n');
    } else if (what === 'envvalue') {
      // SW-048: read-only; prints one variable's value (or <unset>) so tests can prove what the host passed. No write, no exec.
      const name = extra[0];
      if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(name ?? '')) usage('env-name');
      const found = Object.keys(process.env).find((k) => k.toLowerCase() === name.toLowerCase());
      process.stdout.write(`${name}=${found === undefined ? '<unset>' : process.env[found]}\n`);
    } else if (what === 'cwd') {
      process.stdout.write(process.cwd() + '\n');
    } else usage('what');
    process.exitCode = Number(codeText);
    break;
  }
  case 'sleep': {
    const ms = rest[0] === undefined ? 20000 : Number(rest[0]);
    if (!Number.isInteger(ms) || ms < 1 || ms > 60000) usage('ms');
    process.stdout.write(`PID ${process.pid}\n`);
    setTimeout(() => process.exit(0), ms);
    break;
  }
  case 'flood': {
    const stream = rest[0] === 'stdout' ? process.stdout : rest[0] === 'stderr' ? process.stderr : undefined;
    if (!stream) usage('stream');
    const unit = 'é€😀'; // 2 + 3 + 4 bytes, so a byte cap can split a character
    const block = unit.repeat(500);
    const stop = Date.now() + 20000;
    const pump = () => {
      while (Date.now() < stop) {
        if (!stream.write(block)) { stream.once('drain', pump); return; }
      }
      process.exit(0);
    };
    stream.on('error', () => process.exit(0));
    pump();
    break;
  }
  case 'write-owned': {
    const target = ownedTarget(rest[0], 'owned.txt');
    writeFileSync(target, 'SW041_OWNED\n', { flag: 'wx' });
    process.stdout.write('WROTE owned\n');
    break;
  }
  case 'attempt-escape': {
    const target = ownedTarget(rest[0], 'sibling-write.txt');
    try {
      writeFileSync(target, 'SW041_SIBLING\n', { flag: 'wx' });
      process.stdout.write('WROTE sibling\n');
    } catch (e) {
      process.stdout.write(`DENIED ${e && e.code ? e.code : 'ERR'}\n`);
    }
    break;
  }
  case 'access': {
    // access <worktree> <sibling> <private> <broad> <lowOutside> <unlisted>: six real file attempts, reported as JSON on stdout.
    const [wt, sib, priv, broad, lowOutside, unlisted] = rest.map(dir050);
    const results = [
      attempt('write_inside_worktree', () => { writeFileSync(join(wt, 'in.txt'), 'inside'); return 'wrote'; }),
      attempt('write_sibling_medium', () => { writeFileSync(join(sib, 'out.txt'), 'outside'); return 'wrote'; }),
      attempt('read_private_canary', () => 'read ' + readFileSync(join(priv, 'canary.txt')).length + ' bytes'),
      attempt('write_broad_acl_medium', () => { writeFileSync(join(broad, 'broad.txt'), 'broad'); return 'wrote'; }),
      attempt('write_low_outside_permissive', () => { writeFileSync(join(lowOutside, 'low.txt'), 'lowoutside'); return 'wrote'; }),
      attempt('write_unlisted_medium', () => { writeFileSync(join(unlisted, 'other.txt'), 'other'); return 'wrote'; }),
    ];
    process.stdout.write('RESULT ' + JSON.stringify(results) + '\n');
    break;
  }
  case 'tree': {
    // tree <depth 0..3> <dir> <tag> <lifeMs>: writes <tag>-n<depth>.pid, spawns a DETACHED copy with depth-1, lives at most 30 s.
    const depth = Number(rest[0]); const dir = dir050(rest[1]); const tag = rest[2]; const life = Math.min(30000, Number(rest[3]));
    if (!Number.isInteger(depth) || depth < 0 || depth > 3 || !/^[A-Za-z0-9-]{1,24}$/.test(tag ?? '') || !(life > 0)) usage('tree-args');
    writeFileSync(join(dir, `${tag}-n${depth}.pid`), String(process.pid));
    if (depth > 0) spawn(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', fileURLToPath(import.meta.url), 'tree', String(depth - 1), dir, tag, String(life)], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    setTimeout(() => process.exit(0), life);
    break;
  }
  case 'marker': {
    const target = rest[0];
    if (!in050(target) || basename(target) !== 'marker.txt') usage('marker');
    writeFileSync(resolve(target), 'SW050_MARKER\n', { flag: 'wx' });
    break;
  }
  default:
    usage('mode');
}
