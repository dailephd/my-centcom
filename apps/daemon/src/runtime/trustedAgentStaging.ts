import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, closeSync, copyFileSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';

/**
 * C06 trusted agent staging (SW-067). A vendor CLI that is installed under the user's profile cannot be read by the RESTRICTED_LOW_INTEGRITY identity, and a bare
 * `codex.exe` is not the whole program: it starts sibling executables (a command runner, a sandbox helper, a code-mode host, ripgrep). This module therefore pins
 * the WHOLE reviewed file set, not one file:
 *
 *  - REVIEWED_AGENT_BUILDS lists every file (relative path, size, SHA-256) of one exact vendor build. The list was taken from the official npm package
 *    `@openai/codex@0.167.0-win32-x64` (registry integrity recorded below) and matches the installed copy byte for byte. Adding or changing a build is a code review.
 *  - stageAgentBuild() copies a SOURCE tree only if every reviewed file matches; it never overwrites an existing staged directory (a differing one is refused as
 *    tampered, not repaired), copies to a partial directory first and renames, marks the files read-only and grants the restricted identity READ+EXECUTE only.
 *  - verifyStagedTree() re-checks the exact file set (no missing, changed, extra or linked file). It is called at provisioning, at every daemon start and again
 *    right before every launch (without re-hashing the executable the registry already re-hashes), so a silently updated or modified tree can never run.
 * A newer installed version simply does not match a reviewed build and is refused (STAGE_SOURCE_NOT_REVIEWED): updates are never silently equivalent to the pin.
 */

export interface ReviewedFile { readonly rel: string; readonly bytes: number; readonly sha256: string }
export interface ReviewedAgentBuild {
  readonly id: string;
  readonly version: string;
  /** The registry-published integrity of the official package this list was taken from (provenance record; not re-checked offline). */
  readonly npmPackage: string;
  readonly npmIntegrity: string;
  /** The entrypoint inside the staged directory (forward slashes). */
  readonly entrypoint: string;
  readonly files: readonly ReviewedFile[];
}

export const REVIEWED_AGENT_BUILDS: Readonly<Record<string, ReviewedAgentBuild>> = Object.freeze({
  'codex-0.167.0-win32-x64': Object.freeze({
    id: 'codex-0.167.0-win32-x64',
    version: '0.167.0',
    npmPackage: '@openai/codex@0.167.0-win32-x64',
    npmIntegrity: 'sha512-duPCBwflc8qhQdLekbL8fDYF646tW4gj0/l9BDnsVhEzoqm6OwxMAJXDFwSOLUUJPCmjBeM+eHYAx4fP/hwfjg==',
    entrypoint: 'bin/codex.exe',
    // The voice runtime of the package (codex-resources/voice) is deliberately NOT staged: the reviewed operation never uses it.
    files: Object.freeze([
      { rel: 'codex-package.json', bytes: 206, sha256: '1052a791252f14520d3b218c0d0b7a2555c24b4f7b8d60c5b4694c9b4c6787f1' },
      { rel: 'bin/codex.exe', bytes: 369062704, sha256: 'edfdd48f8b458af0906e507b4cb05217b326c3d6e515e9f024e05e3b8d650f70' },
      { rel: 'bin/codex-code-mode-host.exe', bytes: 80328496, sha256: '5acd42f62966dd4a498ebfe04c5cae4c4a644a342a65a21bb53f8f36235c3d35' },
      { rel: 'codex-path/rg.exe', bytes: 4218880, sha256: '14231169855ec5205cf5a1b6f1db358ff4aed4247c86b69ce8aae647c77f6680' },
      { rel: 'codex-resources/codex-command-runner.exe', bytes: 8946992, sha256: '798919649d3069dd6c16292d73f3a5e5239a69843bf4b7ca6e77f412ce6e0d82' },
      { rel: 'codex-resources/codex-windows-sandbox-setup.exe', bytes: 19564848, sha256: '6c55bfe87b35de7842c8025c6a9c041f682fcc5a80d26095579b50b4fa4ba57e' },
    ]),
  }),
});

export type StagingCode = 'BUILD_UNKNOWN' | 'STAGE_SOURCE_NOT_REVIEWED' | 'STAGED_TREE_MODIFIED' | 'STAGE_IO_FAILED' | 'STAGED_TREE_MISSING';
export class StagingError extends Error {
  constructor(public readonly code: StagingCode, public readonly detail?: string) { super(detail ? `${code}:${detail}` : code); this.name = 'StagingError'; }
}

export function sha256FileSync(path: string): string {
  const h = createHash('sha256');
  const fd = openSync(path, 'r');
  try {
    const buf = Buffer.allocUnsafe(4 * 1024 * 1024);
    for (;;) { const n = readSync(fd, buf, 0, buf.length, null); if (n === 0) break; h.update(buf.subarray(0, n)); }
  } finally { closeSync(fd); }
  return h.digest('hex');
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p); else out.push(relative(dir, p).split(sep).join('/'));
    }
  };
  walk(dir);
  return out.sort();
}

/** Checks one directory against a reviewed build. Returns the first problem (a fixed code plus the relative path), never file content. */
export function verifyTree(dir: string, build: ReviewedAgentBuild, o: { hashEntrypoint?: boolean; exact?: boolean } = {}): { ok: true } | { ok: false; code: StagingCode; detail: string } {
  if (!existsSync(dir)) return { ok: false, code: 'STAGED_TREE_MISSING', detail: '.' };
  const hashEntry = o.hashEntrypoint !== false;
  if (o.exact !== false) {
    let present: string[];
    try { present = listFiles(dir); } catch { return { ok: false, code: 'STAGE_IO_FAILED', detail: '.' }; }
    const want = build.files.map((f) => f.rel).sort();
    const extra = present.find((p) => !want.includes(p));
    if (extra !== undefined) return { ok: false, code: 'STAGED_TREE_MODIFIED', detail: `extra:${extra}` };
  }
  for (const f of build.files) {
    const p = join(dir, ...f.rel.split('/'));
    try {
      const st = lstatSync(p);
      if (!st.isFile() || st.isSymbolicLink() || st.size !== f.bytes) return { ok: false, code: 'STAGED_TREE_MODIFIED', detail: f.rel };
      if ((f.rel !== build.entrypoint || hashEntry) && sha256FileSync(p) !== f.sha256) return { ok: false, code: 'STAGED_TREE_MODIFIED', detail: f.rel };
    } catch { return { ok: false, code: 'STAGED_TREE_MODIFIED', detail: f.rel }; }
  }
  return { ok: true };
}

/** The reviewed staging directory of one build under a staging root, and its entrypoint. Pure path arithmetic. */
export const stagedDirOf = (stagingRoot: string, buildId: string): string => join(stagingRoot, buildId);
export const stagedEntrypointOf = (stagingRoot: string, build: ReviewedAgentBuild): string => join(stagedDirOf(stagingRoot, build.id), ...build.entrypoint.split('/'));

export function grantRestrictedReadExecute(dir: string): void {
  const sysRoot = process.env.SystemRoot;
  if (typeof sysRoot !== 'string') throw new StagingError('STAGE_IO_FAILED', 'SystemRoot');
  // S-1-5-12 = RESTRICTED. READ + EXECUTE only: the restricted identity can run the tree and can never modify it.
  execFileSync(join(sysRoot, 'System32', 'icacls.exe'), [dir, '/grant', '*S-1-5-12:(OI)(CI)(RX)'], { windowsHide: true, shell: false, stdio: 'ignore', timeout: 60_000 });
}

/**
 * Stages one reviewed build from `sourceDir` (the vendor directory that contains bin/, codex-path/, codex-resources/ ...) into `<stagingRoot>/<build.id>`.
 * Returns the staged entrypoint. Idempotent: an existing directory is only ever verified, never changed.
 */
export function stageAgentBuild(o: { sourceDir: string; stagingRoot: string; buildId: string }): { entrypoint: string; dir: string; reused: boolean } {
  const build = Object.prototype.hasOwnProperty.call(REVIEWED_AGENT_BUILDS, o.buildId) ? REVIEWED_AGENT_BUILDS[o.buildId] : undefined;
  if (!build) throw new StagingError('BUILD_UNKNOWN');
  const dest = stagedDirOf(o.stagingRoot, build.id);
  if (existsSync(dest)) {
    const v = verifyTree(dest, build);
    if (!v.ok) throw new StagingError('STAGED_TREE_MODIFIED', v.detail);
    return { entrypoint: stagedEntrypointOf(o.stagingRoot, build), dir: dest, reused: true };
  }
  const src = verifyTree(o.sourceDir, build, { exact: false });
  if (!src.ok) throw new StagingError('STAGE_SOURCE_NOT_REVIEWED', src.detail);
  const partial = `${dest}.partial-${process.pid}`;
  try {
    rmSync(partial, { recursive: true, force: true });
    for (const f of build.files) {
      const to = join(partial, ...f.rel.split('/'));
      mkdirSync(dirname(to), { recursive: true });
      copyFileSync(join(o.sourceDir, ...f.rel.split('/')), to);
    }
    const copied = verifyTree(partial, build);
    if (!copied.ok) throw new StagingError('STAGED_TREE_MODIFIED', copied.detail);
    for (const f of build.files) chmodSync(join(partial, ...f.rel.split('/')), 0o444);
    renameSync(partial, dest);
    grantRestrictedReadExecute(dest);
  } catch (e) {
    try { rmSync(partial, { recursive: true, force: true }); } catch { /* best effort; the partial name is task-owned */ }
    if (e instanceof StagingError) throw e;
    throw new StagingError('STAGE_IO_FAILED');
  }
  return { entrypoint: realpathSync.native(stagedEntrypointOf(o.stagingRoot, build)), dir: realpathSync.native(dest), reused: false };
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------
// SW-074: staging of the local project-read MCP adapter closure (four compiled files, including the SW-080 proposal validator and recorder). The restricted identity cannot read the project's build output, and a `.js` file
// there would also need package.json lookups. The adapter is therefore copied as four self-contained `.mjs` files into a DIGEST-NAMED directory (content change = new
// directory) and the restricted identity receives READ+EXECUTE only on that directory. The staged files are what Codex's MCP child runs; they are re-hashed before launches.
// ---------------------------------------------------------------------------------------------------------------------------------------------------
export interface StagedProjectReadAdapter { readonly dir: string; readonly serverScript: string; readonly files: ReadonlyArray<{ readonly path: string; readonly sha256: string }> }

const SERVER_IMPORT = "from '../../context/projectReadService.js'";

export function stageProjectReadAdapter(projectRoot: string): StagedProjectReadAdapter {
  const dist = join(projectRoot, 'apps', 'daemon', 'dist');
  const server = readFileSync(join(dist, 'transports', 'mcp', 'localProjectReadServer.js'), 'utf8');
  const service = readFileSync(join(dist, 'context', 'projectReadService.js'), 'utf8');
  if (server.split(SERVER_IMPORT).length !== 2) throw new Error('ADAPTER_IMPORT_UNEXPECTED');
  const serverMjs = server.replace(SERVER_IMPORT, "from './projectReadService.mjs'")
    .replace("from '../../context/changeProposal.js'", "from './changeProposal.mjs'")
    .replace("from '../../context/proposalRecorder.js'", "from './proposalRecorder.mjs'");
  const proposal = readFileSync(join(dist, 'context', 'changeProposal.js'), 'utf8').replace("from './projectReadService.js'", "from './projectReadService.mjs'");
  const recorder = readFileSync(join(dist, 'context', 'proposalRecorder.js'), 'utf8');
  if (/\bimport\b[^;]*from\s+['"](?!node:|\.\/(?:projectReadService|changeProposal|proposalRecorder)\.mjs)/.test(serverMjs) || /\bimport\b[^;]*from\s+['"](?!node:)/.test(service) || /\bimport\b[^;]*from\s+['"](?!node:|\.\/projectReadService\.mjs)/.test(proposal) || /\bimport\b[^;]*from\s+['"](?!node:)/.test(recorder)) throw new Error('ADAPTER_IMPORT_UNEXPECTED');
  const sha = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex');
  const id = sha([serverMjs, service, proposal, recorder].map(sha).join('\0')).slice(0, 16);
  const dir = join(projectRoot, '.switchyard-data', 'mcp-adapter', id);
  const existed = existsSync(dir);
  mkdirSync(dir, { recursive: true });
  if (lstatSync(dir).isSymbolicLink()) throw new Error('ADAPTER_STAGE_LINK');
  const real = realpathSync.native(dir);
  const want: Array<[string, string]> = [['localProjectReadServer.mjs', serverMjs], ['projectReadService.mjs', service], ['changeProposal.mjs', proposal], ['proposalRecorder.mjs', recorder]];
  if (existed && readdirSync(real).sort().join('|') !== want.map(([n]) => n).sort().join('|')) throw new Error('ADAPTER_STAGE_TAMPERED');
  for (const [name, text] of want) {
    const f = join(real, name);
    if (existsSync(f)) {
      // never repair a differing staged file: a digest-named directory whose content differs was tampered with
      if (lstatSync(f).isSymbolicLink() || sha(readFileSync(f, 'utf8')) !== sha(text)) throw new Error('ADAPTER_STAGE_TAMPERED');
    } else writeFileSync(f, text, { encoding: 'utf8', flag: 'wx' });
  }
  if (readdirSync(real).sort().join('|') !== want.map(([n]) => n).sort().join('|')) throw new Error('ADAPTER_STAGE_TAMPERED');
  const sysRoot = process.env.SystemRoot ?? 'C:\Windows';
  execFileSync(join(sysRoot, 'System32', 'icacls.exe'), [real, '/grant', '*S-1-5-12:(OI)(CI)(RX)'], { windowsHide: true, shell: false, stdio: 'ignore', timeout: 30_000 });
  return { dir: real, serverScript: join(real, 'localProjectReadServer.mjs'), files: want.map(([n, t]) => ({ path: join(real, n), sha256: sha(t) })) };
}

/** Grants the restricted identity READ+EXECUTE only on a daemon-owned directory (used for the capability descriptors directory). */
export function grantRestrictedReadOnly(dir: string): void {
  const sysRoot = process.env.SystemRoot ?? 'C:\Windows';
  execFileSync(join(sysRoot, 'System32', 'icacls.exe'), [dir, '/grant', '*S-1-5-12:(OI)(CI)(RX)'], { windowsHide: true, shell: false, stdio: 'ignore', timeout: 30_000 });
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------
// SW-075: the MCP-ONLY model catalog. Codex 0.167.0 offers the freeform `apply_patch` tool to every catalogued model and no feature flag removes it; its verification step OPENS the
// patch target and answers "applies / does not apply", i.e. it is a guess-oracle over every file the process can read, outside the MCP policy. The supported `model_catalog_json`
// configuration replaces the catalogue; the reviewed catalogue is the pinned Codex's OWN entry for the pinned model with exactly ONE change (apply_patch_tool_type = null). It is derived
// from `codex debug models` of the staged, digest-pinned binary (an empty isolated CODEX_HOME, no network use), verified against a pinned digest of the result (an unreviewed
// Codex catalogue refuses), written once into a digest-named directory and given READ+EXECUTE only to the restricted identity.
// ---------------------------------------------------------------------------------------------------------------------------------------------------
export interface McpOnlyCatalogReview { readonly slug: string; /** SHA-256 of the exact derived catalogue text */ readonly sha256: string; /** the ONLY fields changed from the vendor entry */ readonly overrides: Readonly<Record<string, unknown>> }
export const MCP_ONLY_CATALOGS: Readonly<Record<string, McpOnlyCatalogReview>> = Object.freeze({
  // SW-077: gpt-6.1-sol is a code-mode model: its vendor entry exposes a JavaScript exec tool and six collaboration/sub-agent tools that no feature flag removes. The reviewed derivation changes
  // exactly five fields (asserted field by field against the vendor entry): tool_mode, multi_agent_version, apply_patch_tool_type, experimental_supported_tools, supports_search_tool.
  'gpt-6.1-sol': Object.freeze({
    slug: 'gpt-6.1-sol', sha256: '945e04c6870dc51d89be0823cea417b091ed1c913e63dd095018230023ba1638',
    overrides: Object.freeze({ apply_patch_tool_type: null, tool_mode: null, multi_agent_version: null, experimental_supported_tools: Object.freeze([]) as readonly unknown[],
      // SW-078 (measured with the real model): with supports_search_tool=true the MCP tools are DEFERRED behind tool_search. The real gpt-6.1-sol called tool_search in the Responses-lite wire format and Codex 0.167.0 answered
      // "unsupported call: tool_searchtool_search_tool" (the lite call shape is not routed to the tool_search handler), so no MCP tool was ever reachable. With search disabled the three MCP tools are offered DIRECTLY and tool_search is not offered at all.
      supports_search_tool: false }),
  }),
});
export interface StagedModelCatalog { readonly path: string; readonly sha256: string }
const catalogCache = new Map<string, StagedModelCatalog>();

/** Pure: the reviewed catalogue text for a `codex debug models` output and a REVIEWED slug. Throws CATALOG_UNREVIEWED if the slug has no review, the entry is missing or the result is not the pinned digest. */
export function deriveMcpOnlyCatalog(debugModelsJson: string, slug: string): string {
  const review = Object.prototype.hasOwnProperty.call(MCP_ONLY_CATALOGS, slug) ? MCP_ONLY_CATALOGS[slug] : undefined;
  if (!review) throw new Error('CATALOG_UNREVIEWED');
  let entry: Record<string, unknown> | undefined;
  try { entry = ((JSON.parse(debugModelsJson) as { models?: Array<Record<string, unknown>> }).models ?? []).find((m) => m.slug === slug); } catch { entry = undefined; }
  if (!entry) throw new Error('CATALOG_UNREVIEWED');
  const text = JSON.stringify({ models: [{ ...entry, ...review.overrides }] });
  if (createHash('sha256').update(text, 'utf8').digest('hex') !== review.sha256) throw new Error('CATALOG_UNREVIEWED');
  return text;
}

export function stageMcpOnlyModelCatalog(projectRoot: string, codexExecutable: string, slug: string): StagedModelCatalog {
  const review = Object.prototype.hasOwnProperty.call(MCP_ONLY_CATALOGS, slug) ? MCP_ONLY_CATALOGS[slug] : undefined;
  if (!review) throw new Error('CATALOG_UNREVIEWED');
  const key = `${projectRoot}\0${codexExecutable}\0${slug}`.toLowerCase();
  const cached = catalogCache.get(key);
  if (cached && existsSync(cached.path)) return cached;
  const base = join(projectRoot, '.switchyard-data', 'mcp-adapter');
  const home = join(base, '.catalog-home');
  mkdirSync(home, { recursive: true });
  const sysRoot = process.env.SystemRoot ?? 'C:\Windows';
  const out = execFileSync(codexExecutable, ['debug', 'models'], { env: { SystemRoot: sysRoot, CODEX_HOME: home }, windowsHide: true, shell: false, timeout: 30_000, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] }).toString('utf8');
  const text = deriveMcpOnlyCatalog(out, slug);
  const dir = join(base, `catalog-${review.sha256.slice(0, 16)}`);
  mkdirSync(dir, { recursive: true });
  if (lstatSync(dir).isSymbolicLink()) throw new Error('CATALOG_STAGE_LINK');
  const real = realpathSync.native(dir);
  const f = join(real, 'models.json');
  if (existsSync(f)) { if (lstatSync(f).isSymbolicLink() || readFileSync(f, 'utf8') !== text) throw new Error('CATALOG_STAGE_TAMPERED'); } else writeFileSync(f, text, { encoding: 'utf8', flag: 'wx' });
  if (readdirSync(real).join('|') !== 'models.json') throw new Error('CATALOG_STAGE_TAMPERED');
  execFileSync(join(sysRoot, 'System32', 'icacls.exe'), [real, '/grant', '*S-1-5-12:(OI)(CI)(RX)'], { windowsHide: true, shell: false, stdio: 'ignore', timeout: 30_000 });
  const staged = { path: f, sha256: review.sha256 };
  catalogCache.set(key, staged);
  return staged;
}
