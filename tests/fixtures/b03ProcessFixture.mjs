import { writeFileSync } from 'node:fs';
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
  default:
    usage('mode');
}
