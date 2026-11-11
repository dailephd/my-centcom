import { X509Certificate, createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { rootCertificates } from 'node:tls';
import { join } from 'node:path';
import { grantRestrictedReadExecute, sha256FileSync } from './trustedAgentStaging.js';

/**
 * C06 trusted CA bundle (SW-069). The restricted Windows identity cannot use the Windows certificate verifier that Codex normally relies on (measured in SW-068: Codex's own
 * `doctor` fails TLS validation as the restricted identity and passes for the normal user). The Planner-selected trust source is the Mozilla root store that is BUNDLED INSIDE a
 * verified Node.js release (`tls.rootCertificates`): it is written once to an immutable PEM file, pinned by SHA-256, and handed to the Codex adapter as CODEX_CA_CERTIFICATE.
 *
 * What this is and is not (measured, see the SW-069 report):
 *  - Codex ADDS these roots to the trust it already has; a bundle containing only a private test CA still validated public hosts for the normal user. It is therefore NOT an
 *    exclusive trust set and NOT an endpoint restriction: it widens trust by exactly the pinned roots, which is why the file is pinned and never regenerated silently.
 *  - It does not disable verification: untrusted CAs, expired leaves, wrong host names and incomplete chains still fail with the bundle configured.
 *  - Never regenerated silently: staging recomputes the PEM from the RUNNING Node and refuses unless Node's version, executable digest AND the PEM digest equal the reviewed entry.
 *    A Node update therefore needs a reviewed new entry (code change), exactly like a Codex update.
 *  - Updating: add a REVIEWED_CA_BUNDLES entry for the new Node release (verify the release against nodejs.org SHASUMS256 and its Authenticode signature), then
 *    \`npm run centcom -- stage-ca\`. The old staged directory is left in place (immutable); the profile names the entry it requires.
 *  - Expiry: roots are reported, not enforced: the bundle's earliest NotAfter is recorded in launch evidence; an expired root is inert (it can never validate a chain).
 */

export interface ReviewedCaBundle {
  readonly id: string;
  readonly origin: string;
  readonly generation: string;
  readonly nodeVersion: string;
  /** SHA-256 of the official node.exe of that release (identical to the node.exe inside node-v24.20.0-win-x64.zip, whose zip digest equals nodejs.org SHASUMS256.txt). */
  readonly nodeExeSha256: string;
  readonly certCount: number;
  readonly pemBytes: number;
  readonly pemSha256: string;
  readonly earliestNotAfter: string;
}

export const REVIEWED_CA_BUNDLES: Readonly<Record<string, ReviewedCaBundle>> = Object.freeze({
  'mozilla-node-v24.20.0-win-x64': Object.freeze({
    id: 'mozilla-node-v24.20.0-win-x64',
    origin: 'Mozilla NSS root store as bundled in Node.js v24.20.0 (OpenJS Foundation Authenticode-signed node.exe; release verified against nodejs.org SHASUMS256.txt)',
    generation: 'tls.rootCertificates of the running node.exe; PEM blocks joined with LF plus one trailing LF (deterministic)',
    nodeVersion: 'v24.20.0',
    nodeExeSha256: '5c976096e04e5c2c1f091938926234cc9fbebfe9787ddd149351b3b0ecc707b5',
    certCount: 118,
    pemBytes: 176827,
    pemSha256: '7473d063957ee812a4dd1a56183728b86cb99d6c218274606ad9d18897adf6ab',
    earliestNotAfter: '2028-12-06T15:08:21.000Z',
  }),
});

export type CaBundleCode = 'CA_BUNDLE_UNKNOWN' | 'CA_BUNDLE_MISSING' | 'CA_BUNDLE_UNREADABLE' | 'CA_BUNDLE_MODIFIED' | 'CA_BUNDLE_MALFORMED' | 'CA_SOURCE_NOT_REVIEWED' | 'CA_STAGE_IO_FAILED';
export class CaBundleError extends Error {
  constructor(public readonly code: CaBundleCode, public readonly detail?: string) { super(detail ? `${code}:${detail}` : code); this.name = 'CaBundleError'; }
}

export interface PemInspection { count: number; unparseable: number; expired: number; notYetValid: number; earliestNotAfter: string | null }

/** Parses every certificate block of a PEM text with the platform X.509 parser. Pure. */
export function inspectPem(pem: string, nowMs: number = Date.now()): PemInspection {
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  let unparseable = 0; let expired = 0; let notYetValid = 0; let earliest = Number.POSITIVE_INFINITY;
  for (const b of blocks) {
    try {
      const x = new X509Certificate(b);
      const na = Date.parse(x.validTo); const nb = Date.parse(x.validFrom);
      if (na < nowMs) expired += 1; if (nb > nowMs) notYetValid += 1;
      if (na < earliest) earliest = na;
    } catch { unparseable += 1; }
  }
  return { count: blocks.length, unparseable, expired, notYetValid, earliestNotAfter: Number.isFinite(earliest) ? new Date(earliest).toISOString() : null };
}

/** The PEM the RUNNING Node would produce, with the identity of that Node. */
export function generateMozillaPemFromRunningNode(): { pem: string; nodeVersion: string; nodeExeSha256: string; certCount: number } {
  return { pem: rootCertificates.join('\n') + '\n', nodeVersion: process.version, nodeExeSha256: sha256FileSync(process.execPath), certCount: rootCertificates.length };
}

export type CaVerification = { ok: true; certCount: number; expiredCount: number; earliestNotAfter: string | null } | { ok: false; code: CaBundleCode; detail: string };

/** Fail-closed verification of one PEM file against a reviewed entry: present, regular, not linked, readable, exact digest and size, every block a parseable certificate. */
export function verifyCaBundleFile(path: string, entry: ReviewedCaBundle, nowMs: number = Date.now()): CaVerification {
  if (!existsSync(path)) return { ok: false, code: 'CA_BUNDLE_MISSING', detail: 'absent' };
  let bytes: Buffer;
  try {
    const st = lstatSync(path);
    if (!st.isFile() || st.isSymbolicLink()) return { ok: false, code: 'CA_BUNDLE_MODIFIED', detail: 'not-a-regular-file' };
    bytes = readFileSync(path);
  } catch { return { ok: false, code: 'CA_BUNDLE_UNREADABLE', detail: 'read-failed' }; }
  if (bytes.length !== entry.pemBytes || createHash('sha256').update(bytes).digest('hex') !== entry.pemSha256) return { ok: false, code: 'CA_BUNDLE_MODIFIED', detail: `bytes=${bytes.length}` };
  const insp = inspectPem(bytes.toString('utf8'), nowMs);
  if (insp.count !== entry.certCount || insp.unparseable > 0) return { ok: false, code: 'CA_BUNDLE_MALFORMED', detail: `certs=${insp.count} unparseable=${insp.unparseable}` };
  return { ok: true, certCount: insp.count, expiredCount: insp.expired + insp.notYetValid, earliestNotAfter: insp.earliestNotAfter };
}

export const stagedCaDirOf = (stagingRoot: string, entry: ReviewedCaBundle): string => join(stagingRoot, `ca-${entry.id}`);
export const stagedCaFileOf = (stagingRoot: string, entry: ReviewedCaBundle): string => join(stagedCaDirOf(stagingRoot, entry), 'ca-bundle.pem');

/**
 * Stages the reviewed bundle from the RUNNING Node. Refuses (writes nothing) unless the running Node is exactly the reviewed release and its PEM is exactly the reviewed digest.
 * Idempotent: an existing staged file is only verified, never rewritten; a differing one is refused as tampered.
 */
export function stageCaBundle(o: { stagingRoot: string; id: string }): { path: string; reused: boolean; certCount: number } {
  const entry = Object.prototype.hasOwnProperty.call(REVIEWED_CA_BUNDLES, o.id) ? REVIEWED_CA_BUNDLES[o.id] : undefined;
  if (!entry) throw new CaBundleError('CA_BUNDLE_UNKNOWN');
  const dest = stagedCaFileOf(o.stagingRoot, entry);
  if (existsSync(dest)) {
    const v = verifyCaBundleFile(dest, entry);
    if (!v.ok) throw new CaBundleError(v.code, v.detail);
    return { path: realpathSync.native(dest), reused: true, certCount: v.certCount };
  }
  const gen = generateMozillaPemFromRunningNode();
  const pemSha = createHash('sha256').update(gen.pem, 'utf8').digest('hex');
  if (gen.nodeVersion !== entry.nodeVersion || gen.nodeExeSha256 !== entry.nodeExeSha256 || pemSha !== entry.pemSha256) {
    throw new CaBundleError('CA_SOURCE_NOT_REVIEWED', `node=${gen.nodeVersion} exe=${gen.nodeExeSha256.slice(0, 12)} pem=${pemSha.slice(0, 12)}`);
  }
  const dir = stagedCaDirOf(o.stagingRoot, entry);
  const partial = `${dir}.partial-${process.pid}`;
  try {
    rmSync(partial, { recursive: true, force: true });
    mkdirSync(partial, { recursive: true });
    writeFileSync(join(partial, 'ca-bundle.pem'), gen.pem, { encoding: 'utf8', flag: 'wx' });
    const v = verifyCaBundleFile(join(partial, 'ca-bundle.pem'), entry);
    if (!v.ok) throw new CaBundleError(v.code, v.detail);
    chmodSync(join(partial, 'ca-bundle.pem'), 0o444);
    renameSync(partial, dir);
    grantRestrictedReadExecute(dir); // READ + EXECUTE only: the restricted identity can read the bundle and can never replace or modify it
  } catch (e) {
    try { rmSync(partial, { recursive: true, force: true }); } catch { /* task-owned name */ }
    if (e instanceof CaBundleError) throw e;
    throw new CaBundleError('CA_STAGE_IO_FAILED');
  }
  return { path: realpathSync.native(dest), reused: false, certCount: gen.certCount };
}
