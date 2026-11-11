import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync, realpathSync } from 'node:fs';
import { dirname, join, resolve, sep, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * C06 Windows supervisor build (SW-046). Compiles supervisorMain.cs with the in-box .NET Framework C# compiler at its
 * ABSOLUTE, version-pinned location (never found through PATH). No download, no install, no network. The compiler's
 * temporary files go to a build directory inside the (ignored) output directory, never the system temp.
 *
 * Reproducibility: the INPUTS are pinned (compiler path and SHA-256, source SHA-256, exact arguments) and recorded in
 * <name>.build.json. The in-box C# 5 compiler has no /deterministic option, so the OUTPUT BYTES differ between builds of
 * identical input; the recorded output SHA-256 identifies one build and is what the TypeScript adapter pins.
 * The executable is generated output and must never be committed.
 *
 *   node buildSupervisor.mjs [--out <dir inside apps/daemon/dist or .switchyard-dev/cache>] [--test-hooks]
 *
 * --test-hooks builds a SEPARATE executable (supervisor-testhooks.exe) with the TESTHOOKS symbol: fault-injection and
 * native test fixture modes that the production build does not contain.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..', '..', '..', '..');
const SOURCE = join(HERE, 'supervisorMain.cs');
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const inside = (p, d) => p.toLowerCase().startsWith((d + sep).toLowerCase());

export function defaultOutDir() {
  return join(REPO, 'apps', 'daemon', 'dist', 'runtime', 'windows');
}

export function buildSupervisor({ outDir = defaultOutDir(), testHooks = false, expectedCompilerSha256 } = {}) {
  if (process.platform !== 'win32') throw new Error('UNSUPPORTED_PLATFORM');
  const out = resolve(outDir);
  const allowed = [join(REPO, 'apps', 'daemon', 'dist'), join(REPO, '.switchyard-dev', 'cache')];
  if (!isAbsolute(out) || !allowed.some((a) => inside(out, a))) throw new Error('OUT_DIR_NOT_ALLOWED');
  const systemRoot = process.env.SystemRoot;
  if (typeof systemRoot !== 'string' || !isAbsolute(systemRoot)) throw new Error('SYSTEMROOT_MISSING');
  const csc = join(systemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  if (!existsSync(csc)) throw new Error('BLOCKED_NATIVE_TOOLCHAIN');
  const compilerSha256 = sha256(readFileSync(csc));
  if (expectedCompilerSha256 && expectedCompilerSha256.toLowerCase() !== compilerSha256) throw new Error('COMPILER_DIGEST_MISMATCH');
  const sourceSha256 = sha256(readFileSync(SOURCE));
  const tmp = join(out, 'build-tmp');
  mkdirSync(tmp, { recursive: true });
  const name = testHooks ? 'supervisor-testhooks.exe' : 'supervisor.exe';
  const exe = join(out, name);
  const args = ['/target:exe', '/platform:x64', '/optimize+', '/warn:3', ...(testHooks ? ['/define:TESTHOOKS'] : []), `/out:${exe}`, SOURCE];
  let banner;
  try {
    banner = execFileSync(csc, args, {
      shell: false, windowsHide: true, encoding: 'utf8', timeout: 120000,
      env: { SystemRoot: systemRoot, WINDIR: systemRoot, TEMP: tmp, TMP: tmp },
    });
  } catch (e) {
    throw new Error('COMPILE_FAILED: ' + String(e && e.stdout ? e.stdout : e).slice(0, 2000));
  }
  const bytes = readFileSync(exe);
  const meta = {
    schema: 1, testHooks, compilerPath: csc, compilerSha256, compilerBanner: banner.replace(/\r/g, '').split('\n').filter(Boolean).slice(0, 2).join(' | '),
    sourceFile: 'supervisorMain.cs', sourceSha256, outputFile: name, outputSha256: sha256(bytes), outputBytes: statSync(exe).size,
    arguments: args.map((a) => a.replace(REPO, '<repo>')), byteReproducibleOutput: false,
  };
  writeFileSync(join(out, name + '.build.json'), JSON.stringify(meta, null, 2) + '\n');
  return { ...meta, helperPath: realpathSync.native(exe) };
}

/** Re-checks a recorded build: the source must be unchanged since the build and the file must match its recorded digest. */
export function verifyBuild(outDir = defaultOutDir(), testHooks = false) {
  const name = testHooks ? 'supervisor-testhooks.exe' : 'supervisor.exe';
  const metaPath = join(resolve(outDir), name + '.build.json');
  if (!existsSync(metaPath)) throw new Error('BUILD_METADATA_MISSING');
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'));
  if (meta.schema !== 1 || meta.outputFile !== name || meta.testHooks !== testHooks) throw new Error('BUILD_METADATA_INVALID');
  if (sha256(readFileSync(SOURCE)) !== meta.sourceSha256) throw new Error('BUILD_STALE_SOURCE_CHANGED');
  const exe = join(resolve(outDir), name);
  if (sha256(readFileSync(exe)) !== meta.outputSha256) throw new Error('BUILD_OUTPUT_CHANGED');
  return { helperPath: realpathSync.native(exe), helperSha256: meta.outputSha256, meta };
}

if (process.argv[1] && resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase()) {
  const a = process.argv.slice(2);
  const outIdx = a.indexOf('--out');
  const result = buildSupervisor({ outDir: outIdx >= 0 ? a[outIdx + 1] : undefined, testHooks: a.includes('--test-hooks') });
  process.stdout.write(`built ${result.outputFile} sha256=${result.outputSha256} source=${result.sourceSha256} compiler=${result.compilerSha256}\n`);
}
