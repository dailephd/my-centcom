import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const toolPath = 'packages/npm-distribution/build.mjs';
const repo = realpathSync(resolve(dirname(fileURLToPath(import.meta.url)), '../..'));
const [source, version, format, allowlist, outputArg, ...extra] = process.argv.slice(2);
const packageName = '@dailephd/my-centcom';
const historical = {
  '0.1.0': ['ab35567503a414fefb1f128ae7842382f697399f', ['packages/contracts'], 'Shared contracts and historical schema tests.'],
  '0.2.0': ['819285d83353042d017d3d268e404ca938ea6e91', ['apps', 'packages/contracts', 'tests', 'package.json', 'package-lock.json'], 'Fixture-based daemon and Chromium walking skeleton with a fake driver.'],
};
const applicationPaths = ['apps/daemon', 'apps/extension', 'packages/contracts', 'package.json', 'package-lock.json'];
const immutableV030 = '17b92b9a5175aecf993083c734b728baefeaadcb';
const candidateV040 = '75174c449cf24f8a8e6602a9f88e757543e45a69';

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

function git(...args) {
  return execFileSync('git', ['-C', repo, ...args], { windowsHide: true });
}

function npm(cwd, ...args) {
  return execFileSync(process.execPath, [realpathSync(process.env.CENTCOM_NPM_CLI), ...args], {
    cwd, windowsHide: true, maxBuffer: 16 * 1024 * 1024,
  });
}

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const parse = (path) => JSON.parse(readFileSync(path, 'utf8'));
const write = (path, data) => writeFileSync(path, JSON.stringify(data, null, 2) + '\n', { flag: 'wx' });

function inside(root, path) {
  const child = relative(root, path);
  return child !== '' && child !== '..' && !child.startsWith('..' + sep) && !isAbsolute(child);
}

function files(root, prefix = '') {
  return readdirSync(join(root, prefix), { withFileTypes: true }).flatMap((entry) => {
    const path = prefix ? prefix + '/' + entry.name : entry.name;
    if (entry.isDirectory()) return files(root, path);
    requireThat(entry.isFile(), 'Non-regular package file: ' + path);
    return [path];
  }).sort();
}

function dependencyClosure(buildRoot) {
  const dependencies = {};
  for (const owner of ['apps/daemon', 'apps/extension', 'packages/contracts']) {
    const metadata = parse(join(buildRoot, owner, 'package.json'));
    for (const name of Object.keys(metadata.dependencies ?? {})) {
      if (name === '@my-centcom/contracts') continue;
      requireThat(!name.startsWith('@my-centcom/'), 'Unexpected internal dependency: ' + name);
      const nested = join(buildRoot, owner, 'node_modules', name, 'package.json');
      const installed = parse(existsSync(nested) ? nested : join(buildRoot, 'node_modules', name, 'package.json'));
      requireThat(!dependencies[name] || dependencies[name] === installed.version, 'Conflicting runtime dependency: ' + name);
      dependencies[name] = installed.version;
    }
  }
  return dependencies;
}

async function packageApplication(buildRoot, stage) {
  requireThat(process.platform === 'win32', 'Application assembly requires Windows');
  // Match the release workflow's declaration source. The SDK stays in the
  // build scratch tree; optional native isolation is outside this package.
  const sdkUrl = 'https://registry.npmjs.org/@microsoft/mxc-sdk/-/mxc-sdk-1.0.1.tgz';
  const sdkHash = '416d9607c9d4652395d95c3d9c5f5605f1f2f845da1a63228bee41b7392cef49';
  const response = await fetch(sdkUrl, { redirect: 'error', signal: AbortSignal.timeout(60000) });
  requireThat(response.ok, 'SDK acquisition failed: HTTP ' + response.status);
  const sdkBytes = Buffer.from(await response.arrayBuffer());
  requireThat(sha(sdkBytes) === sdkHash, 'Build-only SDK integrity mismatch');
  const sdkDir = join(buildRoot, '.switchyard-dev/tools/sw087/sdk');
  mkdirSync(sdkDir, { recursive: true });
  const sdkArchive = join(sdkDir, 'sdk.tgz');
  writeFileSync(sdkArchive, sdkBytes, { flag: 'wx' });
  execFileSync('tar.exe', ['-xf', sdkArchive, '-C', sdkDir], { windowsHide: true });
  npm(buildRoot, 'ci', '--ignore-scripts');
  npm(buildRoot, 'run', 'build', '--workspace=packages/contracts');
  npm(buildRoot, 'run', 'build', '--workspace=apps/daemon');
  const shipped = [
    'apps/daemon/dist', 'apps/daemon/package.json',
    'apps/daemon/src/runtime/windows/buildSupervisor.mjs',
    'apps/daemon/src/runtime/windows/supervisorMain.cs',
    'apps/daemon/src/runtime/benign/referenceEcho.mjs',
    'apps/extension/manifest.secure.json', 'apps/extension/scripts/build.mjs', 'apps/extension/src',
    'packages/contracts/package.json', 'packages/contracts/dist', 'packages/contracts/src',
  ];
  for (const path of shipped) {
    mkdirSync(dirname(join(stage, path)), { recursive: true });
    cpSync(join(buildRoot, path), join(stage, path), {
      recursive: true, filter: (entry) => !/\.(?:map|tsbuildinfo)$/i.test(entry),
    });
  }
  for (const path of files(stage)) {
    if (!/\.(?:[cm]?js|ts)$/.test(path)) continue;
    const absolute = join(stage, path);
    const original = readFileSync(absolute, 'utf8');
    const imports = /(['"])@my-centcom\/contracts(\/diagnostics)?\1/g;
    const transformed = original.replace(imports, (_, quote, diagnostics) => {
      const module = diagnostics ? 'diagnostics.js' : 'index.js';
      const target = relative(dirname(absolute), join(stage, 'packages/contracts/dist', module)).split(sep).join('/');
      return quote + (target.startsWith('.') ? target : './' + target) + quote;
    });
    requireThat(!/(['"])@my-centcom\/[^'"]+\1/.test(transformed), 'Unresolved private import: ' + path);
    if (transformed !== original) writeFileSync(absolute, transformed);
  }
  // The source-checkout guard expects repository marker files. An npm install
  // instead pins the daemon root to the installed module's own canonical tree.
  const entry = join(stage, 'apps/daemon/dist/bootstrap/secureMain.js');
  const runtime = readFileSync(entry, 'utf8');
  const checkoutGuard = "pkg.name !== 'my-centcom' || !existsSync(join(root, 'manifest.txt')) || !existsSync(join(root, '.git'))";
  const packageGuard = "pkg.name !== '@dailephd/my-centcom' || root !== canonicalExistingDir(distributionFilePath(new URL('../../../../', import.meta.url)), 'PROJECT_ROOT_INVALID')";
  requireThat(runtime.split(checkoutGuard).length === 2, 'Unrecognized source-checkout guard');
  writeFileSync(entry, "import { fileURLToPath as distributionFilePath } from 'node:url';\n" + runtime.replace(checkoutGuard, packageGuard));

  const daemonManifest = join(stage, 'apps/daemon/package.json');
  const daemon = parse(daemonManifest);
  delete daemon.dependencies['@my-centcom/contracts'];
  writeFileSync(daemonManifest, JSON.stringify(daemon, null, 2) + '\n');
  const bin = 'apps/daemon/dist/bootstrap/setup.js';
  writeFileSync(join(stage, bin), '#!/usr/bin/env node\n' + readFileSync(join(stage, bin), 'utf8'));
  const dependencies = dependencyClosure(buildRoot);
  const esbuild = parse(join(buildRoot, 'node_modules/esbuild/package.json')).version;
  return { type: 'module', engines: { node: '>=24' }, bin: { centcom: bin }, scripts: { centcom: 'node ' + bin }, dependencies: { ...dependencies, esbuild } };
}

requireThat(!extra.length && /^[0-9a-f]{40}$/.test(source ?? '') && format === '1' && outputArg,
  'Usage: build.mjs SOURCE_COMMIT PACKAGE_VERSION 1 SOURCE_ALLOWLIST OUTPUT_ROOT');
requireThat(['0.1.0', '0.2.0', '0.3.0', '0.4.0'].includes(version), 'Unsupported version');
const checkpoint = historical[version];
const expected = checkpoint ? checkpoint[1] : applicationPaths;
requireThat(allowlist === expected.join(','), 'SOURCE_ALLOWLIST differs from the reviewed release allowlist');
requireThat(git('cat-file', '-t', source).toString().trim() === 'commit', 'Expected immutable commit');
if (checkpoint || version === '0.3.0') {
  requireThat(source === (checkpoint?.[0] ?? immutableV030), 'Source identity does not match this version');
} else {
  git('merge-base', '--is-ancestor', candidateV040, source);
  for (const path of ['package.json', 'apps/daemon/package.json', 'apps/extension/package.json']) {
    requireThat(JSON.parse(git('show', source + ':' + path)).version === version, 'Release version mismatch: ' + path);
  }
}
const tool = git('rev-parse', 'HEAD').toString().trim();
requireThat(git('rev-parse', tool + ':' + toolPath).equals(git('hash-object', '--path=' + toolPath, toolPath)),
  'Run a committed copy of the packaging transform');

const cache = realpathSync(join(repo, '.switchyard-dev/cache'));
requireThat(inside(repo, cache), 'Cache must resolve within the project');
const output = resolve(outputArg);
requireThat(inside(cache, output) && inside(cache, realpathSync(dirname(output))) && !existsSync(output),
  'OUTPUT_ROOT must be new and directly under an existing project cache directory');
for (const name of ['TEMP', 'TMP', 'TMPDIR', 'npm_config_cache', 'npm_config_logs_dir']) {
  requireThat(process.env[name] && inside(cache, realpathSync(process.env[name])), name + ' must resolve inside project cache');
}
requireThat(process.env.npm_config_registry === 'https://registry.npmjs.org/', 'Expected public npm registry');
requireThat(process.env.CENTCOM_NPM_CLI && isAbsolute(process.env.CENTCOM_NPM_CLI), 'Set CENTCOM_NPM_CLI to the installed npm-cli.js path');
const npmVersion = npm(repo, '--version').toString().trim();

const tracked = git('ls-tree', '-r', source, '--', ...expected).toString().trim().split('\n');
requireThat(tracked.every((entry) => /^100(?:644|755) blob [0-9a-f]{40}\t[A-Za-z0-9_.\/-]+$/.test(entry)
  && !/(?:\/|\t)(?:\.env(?:[./]|$)|\.npmrc(?:\/|$)|node_modules\/|\.switchyard-(?:dev|data)\/)|\.(?:db|sqlite|pem|pfx|log)$/i.test(entry)), 'Unsafe source archive member');

mkdirSync(output);
const stage = join(output, 'package');
mkdirSync(stage);
const archive = join(output, 'source.zip');
git('archive', '--format=zip', '--output=' + archive, source, '--', ...expected);
const capabilities = checkpoint?.[2] ?? 'Existing Windows daemon, secure native host, setup CLI and Chrome extension.';
const limits = checkpoint
  ? 'Source-only archival checkpoint. No executable or install lifecycle hooks. Historical lockfiles may contain vulnerable dependencies.'
  : 'Windows and Node 24 required. Setup and Chrome loading are explicit actions. Trusted CLI execution is NOT_ISOLATED. Production TEST is disabled and unverified. Optional native isolation tooling is outside this distribution.';
let application = {};
if (checkpoint) {
  cpSync(archive, join(stage, 'source.zip'));
} else {
  const buildRoot = join(output, 'build');
  mkdirSync(buildRoot);
  execFileSync('tar.exe', ['-xf', archive, '-C', buildRoot], { windowsHide: true });
  application = await packageApplication(buildRoot, stage);
}
write(join(stage, 'package.json'), {
  name: packageName, version, description: capabilities, license: 'UNLICENSED', ...application,
  ...(version === '0.4.0' ? { publishConfig: { access: 'public', registry: 'https://registry.npmjs.org/' } } : {}),
  files: checkpoint ? ['source.zip', 'provenance.json'] : ['apps', 'packages/contracts', 'provenance.json', ...(version === '0.4.0' ? ['CHANGELOG.md'] : [])],
});
if (version === '0.4.0') {
  writeFileSync(join(stage, 'README.md'), git('show', source + ':docs/releases/v0.4.0.md'), { flag: 'wx' });
  writeFileSync(join(stage, 'CHANGELOG.md'), git('show', source + ':CHANGELOG.md'), { flag: 'wx' });
} else writeFileSync(join(stage, 'README.md'), [
  '# my-centcom ' + version, '',
  checkpoint ? 'HISTORICAL SOURCE CHECKPOINT' : 'WINDOWS APPLICATION DISTRIBUTION', '',
  capabilities, '', limits, '', 'Original source: ' + source, '',
  ...(checkpoint ? [] : [
    'In a dedicated writable npm project install this package as a local dependency.',
    'Run node_modules\\.bin\\centcom.cmd plan and status to review the installation.',
    'Follow plan for attended setup. Use --register-native-host --consent only when approving Chrome native-host registration.',
    'Load the generated unpacked extension from the location shown by setup.', '',
  ]),
].join('\n'), { flag: 'wx' });
const fileHashes = Object.fromEntries(files(stage).map((path) => [path, sha(readFileSync(join(stage, path)))]));
const provenance = {
  ORIGINAL_SOURCE_SHA: source, PACKAGING_TOOL_SHA: tool, DIST_FORMAT_VERSION: format,
  PACKAGE_CONTENT_SHA256: sha(JSON.stringify(fileHashes)), CAPABILITIES_INCLUDED: capabilities, KNOWN_LIMITATIONS: limits,
  NPM_PACKAGE_VERSION: version, SOURCE_ARCHIVE_SHA256: sha(readFileSync(archive)), nodeVersion: process.version, npmVersion, fileHashes,
};
write(join(stage, 'provenance.json'), provenance);
const dry = npm(stage, 'pack', '--dry-run', '--json');
const packed = npm(stage, 'pack', '--json');
const unpack = (data) => {
  const json = JSON.parse(data);
  return Array.isArray(json) ? json[0] : json[packageName];
};
const result = unpack(packed);
const names = (record) => record.files.map((file) => file.path).sort().join('\n');
requireThat(names(result) === names(unpack(dry)) && names(result) === [...Object.keys(fileHashes), 'provenance.json'].sort().join('\n'),
  'Packed file inventory does not match the approved staged files');
write(join(output, 'evidence.json'), { ...provenance, PACKED_ARTIFACT_SHA256: sha(readFileSync(join(stage, result.filename))), pack: result });
console.log(join(output, 'evidence.json'));
