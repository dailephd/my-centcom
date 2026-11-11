import { writeFileSync, mkdirSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve, sep, basename, isAbsolute } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

/**
 * SW-046 TEST-ONLY payload for the Windows Job-supervised launch tests. It is started ONLY by tests, through the host
 * (or by the native test-hooks fixture), as: <node> <this file> <mode> ...
 * It accepts a small fixed grammar, rejects everything else (exit 64), and writes only fixed-shape files strictly inside
 * the SW-046 scratch tree. Every long-running mode exits by itself (hard cap 30 s) so a defect cannot leak a process.
 *
 *   info                            prints JSON {argv, cwd, envKeys}
 *   echo <exit 0..9>                writes ECHO_OUT to stdout and ECHO_ERR to stderr, interleaved, exits with <exit>
 *   unicode                         prints a multi-byte line
 *   tree <depth 0..3> <dir> <tag> <lifeMs>      writes <tag>-n<depth>.pid, spawns a DETACHED copy with depth-1, lives lifeMs
 *   leave <depth 0..3> <dir> <tag> <lifeMs> <rootMs>   like tree, but the ROOT exits after rootMs leaving detached descendants
 *   marker <abs path .../marker.txt>            creates the marker file (proves the image executed)
 *   write-sibling <abs path .../sibling-write.txt>      isolation negative control: an unsandboxed child CAN write here
 *   flood <stdout|stderr>           multi-byte floods until stopped (self-exit after 20 s)
 *   owner <repo> <tmp> <treeDir> <helperPath> <helperSha256> <tag>   test-owned JS owner that runs a supervised tree
 */

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw046');
const usage = (m) => { process.stderr.write(`FIXTURE_REJECTED ${m}\n`); process.exit(64); };
const inScratch = (p) => typeof p === 'string' && isAbsolute(p) && !p.includes('..') && resolve(p).toLowerCase().startsWith((SCRATCH + sep).toLowerCase());
const dirArg = (p) => { if (!inScratch(p)) usage('path'); return resolve(p); };
const fileArg = (p, name) => { if (!inScratch(p) || basename(p) !== name) usage('file'); return resolve(p); };
const intArg = (v, lo, hi) => { const n = Number(v); if (!Number.isInteger(n) || n < lo || n > hi) usage('int'); return n; };
const tagArg = (t) => { if (!/^[A-Za-z0-9-]{1,24}$/.test(t ?? '')) usage('tag'); return t; };

const [mode, ...rest] = process.argv.slice(2);
const self = fileURLToPath(import.meta.url);

function spawnTree(depth, dir, tag, life, rootMs) {
  writeFileSync(join(dir, `${tag}-n${depth}.pid`), String(process.pid));
  process.stdout.write(`PID ${process.pid}\n`);
  if (depth > 0) {
    spawn(process.execPath, [self, 'tree', String(depth - 1), dir, tag, String(life)], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  }
  setTimeout(() => process.exit(0), rootMs ?? life);
}

switch (mode) {
  case 'info':
    process.stdout.write(JSON.stringify({ argv: process.argv.slice(3), cwd: process.cwd(), envKeys: Object.keys(process.env).map((k) => k.toUpperCase()).sort() }) + '\n');
    break;
  case 'echo': {
    const code = intArg(rest[0], 0, 9);
    process.stdout.write('ECHO_OUT_1\n'); process.stderr.write('ECHO_ERR_1\n'); process.stdout.write('ECHO_OUT_2\n'); process.stderr.write('ECHO_ERR_2\n');
    process.exitCode = code;
    break;
  }
  case 'unicode': process.stdout.write('héllo € 😀\n'); break;
  case 'tree': {
    const depth = intArg(rest[0], 0, 3); const dir = dirArg(rest[1]); const tag = tagArg(rest[2]); const life = intArg(rest[3], 1, 30000);
    spawnTree(depth, dir, tag, life);
    break;
  }
  case 'leave': {
    const depth = intArg(rest[0], 0, 3); const dir = dirArg(rest[1]); const tag = tagArg(rest[2]); const life = intArg(rest[3], 1, 30000); const rootMs = intArg(rest[4], 1, 30000);
    spawnTree(depth, dir, tag, life, rootMs);
    break;
  }
  case 'marker': writeFileSync(fileArg(rest[0], 'marker.txt'), 'SW046_MARKER\n', { flag: 'wx' }); break;
  case 'write-sibling': {
    const target = fileArg(rest[0], 'sibling-write.txt');
    try { writeFileSync(target, 'SW046_SIBLING\n', { flag: 'wx' }); process.stdout.write('WROTE sibling\n'); }
    catch (e) { process.stdout.write(`DENIED ${e && e.code ? e.code : 'ERR'}\n`); }
    break;
  }
  case 'flood': {
    const stream = rest[0] === 'stdout' ? process.stdout : rest[0] === 'stderr' ? process.stderr : undefined;
    if (!stream) usage('stream');
    const block = 'é€😀'.repeat(500);
    const stop = Date.now() + 20000;
    const pump = () => { while (Date.now() < stop) { if (!stream.write(block)) { stream.once('drain', pump); return; } } process.exit(0); };
    stream.on('error', () => process.exit(0));
    pump();
    break;
  }
  case 'owner': {
    const [repo, tmp, treeDir, helperPath, helperSha, tag] = rest;
    for (const p of [repo, tmp]) dirArg(p);
    dirArg(treeDir); tagArg(tag);
    const { createBoundedProcessHost } = await import(pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', 'runtime', 'boundedProcessHost.js')).href);
    const { createWindowsJobSupervisor } = await import(pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', 'runtime', 'windows', 'windowsJobSupervisor.js')).href);
    const exe = process.execPath;
    const host = createBoundedProcessHost({
      approvedProjectRoot: repo, approvedExecutablePath: exe, approvedExecutableSha256: createHash('sha256').update(readFileSync(exe)).digest('hex'),
      supervisor: createWindowsJobSupervisor({ helperPath, helperSha256: helperSha }),
    });
    host.run({ runId: 'run.owner-' + tag, executablePath: exe, args: [self, 'tree', '2', treeDir, tag, '25000'], cwd: repo, environment: { SystemRoot: process.env.SystemRoot, TEMP: tmp, TMP: tmp } }).then(() => process.exit(0), () => process.exit(3));
    setInterval(() => undefined, 1000); // stay alive until the test kills this owner
    break;
  }
  default: usage('mode');
}
